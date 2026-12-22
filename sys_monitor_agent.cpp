// [AI] Системный агент мониторинга. Собирает метрики хоста (CPU, память, сеть, диски,
// [AI] процессы, docker) и отправляет их по UDP/multicast в формате JSON.
// [AI] Целевые платформы: Linux (полный набор метрик) и macOS (частичная поддержка,
// [AI] без /proc-метрик). Windows НЕ поддерживается намеренно.
// [AI] Зависимости: Boost (asio, beast, algorithm, json), OpenSSL (опционально для Slack/HTTPS).
// [AI] Сборка: CMake 3.25+, C++20. Единственный исполняемый файл: dsp.
#include <sys/statvfs.h>
#include <string>
#include <unistd.h>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <iostream>
#include <sys/stat.h>
#include <fcntl.h>
#include <ctime>

#ifdef __APPLE__
#include <sys/types.h>
#include <sys/sysctl.h>
#include <mach/mach.h>
#include <mach/mach_host.h>
#include <mach/processor_info.h>
#include <mach/vm_statistics.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#endif

#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>

#include <atomic>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <vector>
#include <algorithm>
#include <utility>
#include <boost/algorithm/string.hpp>
#include <boost/asio.hpp>
#include <boost/json.hpp>   // implemented in boost_json.cpp
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <array>
#include <deque>
#include <memory>


#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/version.hpp>

// [AI] USESSL отключён по умолчанию. Без него нет Slack-уведомлений.
// [AI] Для включения: cmake -DUSE_SSL=ON (или g++ -DUSESSL ... -lssl -lcrypto).
#ifdef USESSL
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/beast/ssl.hpp>
namespace ssl = boost::asio::ssl;
#endif

namespace beast = boost::beast;
namespace http = beast::http;
namespace json = boost::json;

extern char ** environ;

std::string VERSION = "1.17.0 (free) tcp host dailyreport hostinfo iftop xtest diskio psi vmstat";
int DEBOUNCE_TIME_SEC = 10 * 60;

std::string APP_KEY = "NEWTESTKEY";
std::string CRYPTO_KEY = "";
std::string SLACK_PATH = "";
std::string SYSTEM_ROOT = "/";

std::string get_app_key() {
    return APP_KEY;
}

void daemonize() {
    pid_t pid = fork();
    if (pid < 0)        exit(EXIT_FAILURE);
    if (pid > 0)        exit(EXIT_SUCCESS);
    if (setsid() < 0)   exit(EXIT_FAILURE);

    pid = fork();
    if (pid < 0)        exit(EXIT_FAILURE);
    if (pid > 0)        exit(EXIT_SUCCESS);

    umask(0);

    if (chdir("/") < 0) {
        std::cerr << "Error: chdir failed." << std::endl;
        exit(EXIT_FAILURE);
    }

    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);

    open("/dev/null", O_RDONLY);
    open("/dev/null", O_WRONLY);
    open("/dev/null", O_WRONLY);
}




// [AI] ВНИМАНИЕ: мёртвый код. Блок CRYPTO_USESSL содержит собственный main() и никогда
// [AI] не компилируется вместе с основным проектом. boost::crypto не существует в стандартной
// [AI] поставке Boost — этот фрагмент является незавершённым прототипом шифрования.
// [AI] Рекомендация: вынести в отдельный файл-прототип или удалить.
#ifdef CRYPTO_USESSL

#include <boost/crypto.hpp>
std::string aesEncrypt(const std::string& plaintext, const std::string& key, const std::string& iv) {
    namespace crypto = boost::crypto;

    // Ensure the key and IV are the correct size
    if (key.size() != crypto::aes::key_size<256>::value) {
        throw std::runtime_error("Key must be 256 bits (32 bytes).");
    }
    if (iv.size() != crypto::aes::block_size::value) {
        throw std::runtime_error("IV must be 16 bytes.");
    }

    // Create the AES encryption object in CBC mode
    crypto::aes::cbc_encryptor encryptor(
        std::vector<uint8_t>(key.begin(), key.end()),
        std::vector<uint8_t>(iv.begin(), iv.end())
    );

    // Perform encryption
    std::vector<uint8_t> input(plaintext.begin(), plaintext.end());
    std::vector<uint8_t> encrypted = encryptor.process(input);

    return std::string(encrypted.begin(), encrypted.end());
}

int main() {
    try {
        // Example input
        std::string plaintext = "Hello, AES encryption!";
        std::string key = "0123456789abcdef0123456789abcdef"; // 32-byte key (256-bit)
        std::string iv = "abcdef1234567890";                  // 16-byte IV

        // Encrypt the plaintext
        std::string encrypted = aesEncrypt(plaintext, key, iv);

        // Print encrypted data in hex format
        std::cout << "Encrypted: ";
        for (unsigned char c : encrypted) {
            std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)c;
        }
        std::cout << std::endl;

    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
    }

    return 0;
}
#endif

uint64_t time_current_milliseconds() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}


/** Set on SIGINT/SIGTERM: running external commands are killed instead of being waited for. */
std::atomic<bool> stopping{false};

constexpr std::chrono::seconds COMMAND_TIMEOUT{10};

struct CommandResult {
    std::string output;
    int exit_code = -1;
};

/** Runs a shell command; throws if it cannot be started, is not installed or exceeds the timeout. */
CommandResult run_command(const std::string & cmd, std::chrono::seconds timeout = COMMAND_TIMEOUT) {
    using clock = std::chrono::steady_clock;

    int fds[2];
#ifdef __APPLE__
    const int pipe_result = pipe(fds);
#else
    const int pipe_result = pipe2(fds, O_CLOEXEC);
#endif
    if (pipe_result != 0) {
        throw std::runtime_error("Cannot create a pipe for [" + cmd + "]");
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
    posix_spawnattr_t attributes;
    posix_spawnattr_init(&attributes);
    short flags = POSIX_SPAWN_SETPGROUP;    // own group: a timeout kills the whole pipeline
#ifdef __APPLE__
    flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;   // there is no pipe2()
    posix_spawn_file_actions_addinherit_np(&actions, STDERR_FILENO);
#endif
    posix_spawnattr_setflags(&attributes, flags);
    posix_spawnattr_setpgroup(&attributes, 0);

    char shell[] = "sh", option[] = "-c";
    std::string command = cmd;
    char * argv[] = {shell, option, command.data(), nullptr};
    pid_t pid = -1;
    const int spawn_error = posix_spawn(&pid, "/bin/sh", &actions, &attributes, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attributes);
    close(fds[1]);
    if (spawn_error != 0) {
        close(fds[0]);
        throw std::runtime_error("Cannot run [" + cmd + "]: " + std::strerror(spawn_error));
    }

    const auto deadline = clock::now() + timeout;
    auto expired = [&] { return stopping || clock::now() >= deadline; };

    CommandResult result;
    bool finished = false;
    std::array<char, 16384> buffer;
    while (!finished && !expired()) {
        pollfd poll_fd{fds[0], POLLIN, 0};
        if (poll(&poll_fd, 1, 200) <= 0) {
            continue;   // nothing yet, or interrupted
        }
        const auto count = read(fds[0], buffer.data(), buffer.size());
        if (count > 0) {
            result.output.append(buffer.data(), static_cast<size_t>(count));
        } else if (count == 0 || errno != EINTR) {
            finished = true;
        }
    }
    close(fds[0]);

    int status = 0;
    pid_t waited = 0;
    while (finished && (waited = waitpid(pid, &status, WNOHANG)) == 0 && !expired()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    if (waited == 0) {
        kill(-pid, SIGKILL);
        waitpid(pid, &status, 0);
        throw std::runtime_error("[" + cmd + "] " + (stopping ? "interrupted" : "timed out"));
    }
    result.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    if (result.exit_code == 127) {
        throw std::runtime_error("[" + cmd + "] is not installed");
    }
    return result;
}

/** For commands that always print something when they work. */
std::string command_output(const std::string & cmd) {
    auto result = run_command(cmd);
    if (result.output.empty()) {
        throw std::runtime_error("[" + cmd + "] printed nothing, exit code " + std::to_string(result.exit_code));
    }
    return result.output;
}

/** string & json tools */
std::string trim(const std::string &str) {
    auto blanks = " \t\n\r\f\v";
    size_t start = str.find_first_not_of(blanks);
    if (start == std::string::npos) {
        return "";
    }
    size_t end = str.find_last_not_of(blanks);
    return str.substr(start, end - start + 1);
}


std::string join(const std::vector<std::string> & parts, const std::string & delimiter) {
    std::string result;
    for (size_t i = 0; i < parts.size(); i++) {
        if (i > 0) {
            result += delimiter;
        }
        result += parts[i];
    }
    return result;
}

std::vector<std::string> split(const std::string & line, const std::string & separator) {
    std::vector<std::string> result;
    boost::split(result, line, boost::is_any_of(separator), boost::token_compress_on);
    return result;
}

/** Like split(), but an empty string gives no items rather than one empty item. */
std::vector<std::string> split_list(const std::string & line, const std::string & separator) {
    std::vector<std::string> result;
    for (auto & part : split(line, separator)) {
        if (auto item = trim(part); !item.empty()) {
            result.push_back(std::move(item));
        }
    }
    return result;
}

/** Cuts to max_bytes without splitting a UTF-8 character. */
std::string truncate_utf8(const std::string & value, size_t max_bytes) {
    if (value.size() <= max_bytes) {
        return value;
    }
    size_t end = max_bytes;
    while (end > 0 && (static_cast<unsigned char>(value[end]) & 0xC0) == 0x80) {
        --end;
    }
    return value.substr(0, end);
}

/** Replaces invalid UTF-8 with '?': the receiver rejects a packet with a single bad byte. */
std::string valid_utf8(const std::string & value) {
    std::string result;
    result.reserve(value.size());
    auto byte = [&value](size_t i) { return i < value.size() ? static_cast<unsigned char>(value[i]) : 0u; };

    for (size_t i = 0; i < value.size();) {
        const unsigned lead = byte(i);
        const unsigned second = byte(i + 1);
        size_t length = 0;
        if (lead < 0x80)                       length = 1;
        else if (lead >= 0xC2 && lead <= 0xDF) length = 2;
        else if (lead >= 0xE0 && lead <= 0xEF) length = 3;
        else if (lead >= 0xF0 && lead <= 0xF4) length = 4;

        bool valid = length > 0;
        for (size_t n = 1; valid && n < length; n++) {
            valid = (byte(i + n) & 0xC0) == 0x80;
        }
        // overlong forms, surrogates and code points above U+10FFFF
        if ((lead == 0xE0 && second < 0xA0) || (lead == 0xED && second > 0x9F)
            || (lead == 0xF0 && second < 0x90) || (lead == 0xF4 && second > 0x8F)) {
            valid = false;
        }
        if (valid) {
            result.append(value, i, length);
            i += length;
        } else {
            result += '?';
            i++;
        }
    }
    return result;
}

using Fields = std::vector<std::pair<std::string, std::string>>;

json::object as_json_object(const Fields & fields) {
    json::object result;
    for (const auto & [name, value] : fields) {
        result[valid_utf8(name)] = valid_utf8(value);
    }
    return result;
}

// The largest IPv4 UDP payload, and what remains of it for "data" after the common fields.
constexpr size_t MAX_UDP_PAYLOAD = 65507;
constexpr size_t MAX_DATA_BYTES = MAX_UDP_PAYLOAD - 1024;
constexpr size_t MAX_COMMAND_BYTES = 500;   // the backend stores no more than this

/** Keeps as many rows as fit one datagram; put the important rows first. */
json::array fit_packet(json::array rows, const std::string & action) {
    size_t bytes = 2;
    size_t used = 0;
    for (; used < rows.size(); ++used) {
        bytes += json::serialize(rows[used]).size() + 1;
        if (bytes > MAX_DATA_BYTES) {
            break;
        }
    }
    if (used < rows.size()) {
        std::cerr << action << ": packet is full, " << rows.size() - used
                  << " of " << rows.size() << " rows dropped\n";
        rows.erase(rows.begin() + static_cast<std::ptrdiff_t>(used), rows.end());
    }
    return rows;
}

const std::string & get_hostname() {
    static const std::string name = [] {
        char hostname[256] = {};
        return gethostname(hostname, sizeof(hostname) - 1) == 0 ? std::string(hostname) : std::string();
    }();
    return name;
}


std::string inject_common_data(const std::string & action, json::value data) {
    json::object packet;
    packet["action"] = "monitor-" + action;
    packet["appkey"] = valid_utf8(get_app_key());
    packet["host"] = valid_utf8(get_hostname());
    packet["time"] = std::to_string(time(nullptr));
    packet["data"] = std::move(data);
    return json::serialize(packet);
}


struct NetworkStats {
    uint64_t rx_bytes;
    uint64_t tx_bytes;
};

std::map<std::string, NetworkStats> getNetworkStats() {
    std::map<std::string, NetworkStats> result;
#ifdef __APPLE__
    struct ifaddrs *ifap = nullptr;
    if (getifaddrs(&ifap) == 0) {
        for (struct ifaddrs *ifa = ifap; ifa != nullptr; ifa = ifa->ifa_next) {
            if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_LINK && ifa->ifa_data) {
                struct if_data *ifd = reinterpret_cast<struct if_data *>(ifa->ifa_data);
                result[ifa->ifa_name] = NetworkStats{ifd->ifi_ibytes, ifd->ifi_obytes};
            }
        }
        freeifaddrs(ifap);
    }
#else
    std::ifstream net_dev("/proc/net/dev");
    std::string line;
    while (std::getline(net_dev, line)) {
        const auto colon = line.rfind(':');   // the two header lines have none
        if (colon == std::string::npos) {
            continue;
        }
        unsigned long long rx_bytes, tx_bytes;
        if (std::sscanf(line.c_str() + colon + 1, "%llu %*s %*s %*s %*s %*s %*s %*s %llu", &rx_bytes, &tx_bytes) == 2) {
            result[trim(line.substr(0, colon))] = NetworkStats{rx_bytes, tx_bytes};
        }
    }
#endif
    return result;
}


/** Rates since the previous call. Not reentrant: one metric is never collected twice at a time. */
json::value network_usage() {
    using clock = std::chrono::steady_clock;
    static std::map<std::string, NetworkStats> previous;
    static clock::time_point previous_time;

    if (previous.empty()) {
        previous = getNetworkStats();
        previous_time = clock::now();
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }

    auto current = getNetworkStats();
    const auto now = clock::now();
    const double duration = std::max(std::chrono::duration<double>(now - previous_time).count(), 0.001);

    json::array result;
    for (const auto & [name, stats] : current) {
        const auto before = previous.find(name);
        if (before == previous.end()) {
            continue;   // a new interface has no rate until the next packet
        }
        auto rate = [duration](uint64_t from, uint64_t to) {
            return to >= from ? static_cast<double>(to - from) / duration : 0.0;   // counter was reset
        };
        const double read = rate(before->second.rx_bytes, stats.rx_bytes);
        const double transfer = rate(before->second.tx_bytes, stats.tx_bytes);
        // "read" and "transfer" are the same rates under their old names: the backend takes
        // those for counters since boot and stores their differences.
        result.push_back({{"name", valid_utf8(name)},
                          {"read", read},
                          {"transfer", transfer},
                          {"read_bytes_per_s", read},
                          {"transfer_bytes_per_s", transfer}});
    }
    previous = std::move(current);
    previous_time = now;
    return result;
}


json::value get_memory_info() {
    json::array result;
    auto add = [&result](const std::string & name, uint64_t kilobytes) {
        json::object item;
        item[name] = kilobytes;
        result.push_back(std::move(item));
    };
#ifdef __APPLE__
    int64_t total_mem = 0;
    size_t len = sizeof(total_mem);
    if (sysctlbyname("hw.memsize", &total_mem, &len, nullptr, 0) == 0) {
        add("MemTotal", static_cast<uint64_t>(total_mem) / 1024);
    }
    vm_size_t page_size = 0;
    mach_port_t mach_port = mach_host_self();
    mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
    vm_statistics64_data_t vm_stats;
    if (host_page_size(mach_port, &page_size) == KERN_SUCCESS &&
        host_statistics64(mach_port, HOST_VM_INFO64, (host_info64_t)&vm_stats, &count) == KERN_SUCCESS) {
        auto kilobytes = [page_size](uint64_t pages) { return pages * page_size / 1024; };
        add("MemFree", kilobytes(vm_stats.free_count));
        add("MemAvailable", kilobytes(uint64_t(vm_stats.free_count) + vm_stats.inactive_count));
        add("Active", kilobytes(vm_stats.active_count));
        add("Inactive", kilobytes(vm_stats.inactive_count));
        add("Wired", kilobytes(vm_stats.wire_count));
        add("Compressed", kilobytes(vm_stats.compressor_page_count));
    }
    mach_port_deallocate(mach_task_self(), mach_port);
#else
    constexpr size_t max_lines = 20;
    std::ifstream file("/proc/meminfo");
    std::string line;
    while (result.size() < max_lines && std::getline(file, line)) {
        std::istringstream iss(line);
        std::string name;
        uint64_t value;
        if (iss >> name >> value) {
            if (name.back() == ':') {
                name.pop_back();
            }
            add(name, value);
        }
    }
#endif
    if (result.empty()) {
        throw std::runtime_error("memory statistics are not available");
    }
    return result;
}

uint64_t get_uptime() {
#ifdef __APPLE__
    struct timeval boottime;
    size_t len = sizeof(boottime);
    int mib[2] = {CTL_KERN, KERN_BOOTTIME};
    if (sysctl(mib, 2, &boottime, &len, nullptr, 0) == 0) {
        return static_cast<uint64_t>(time(nullptr) - boottime.tv_sec);
    }
    return 0;
#else
    std::ifstream file("/proc/uptime");
    double uptime = 0;
    file >> uptime;
    return static_cast<uint64_t>(uptime);
#endif
}


struct CPUStats {
    uint64_t user = 0;
    uint64_t nice = 0;
    uint64_t system = 0;
    uint64_t idle = 0;
    uint64_t iowait = 0;
    uint64_t irq = 0;
    uint64_t softirq = 0;
    uint64_t steal = 0;
};


/** The whole machine first, then every core. */
std::vector<CPUStats> read_CPU_stats() {
    std::vector<CPUStats> result;
#ifdef __APPLE__
    mach_port_t host_port = mach_host_self();
    mach_msg_type_number_t count = HOST_CPU_LOAD_INFO_COUNT;
    host_cpu_load_info_data_t host_info;
    CPUStats total;
    if (host_statistics(host_port, HOST_CPU_LOAD_INFO, (host_info_t)&host_info, &count) == KERN_SUCCESS) {
        total.user = host_info.cpu_ticks[CPU_STATE_USER];
        total.nice = host_info.cpu_ticks[CPU_STATE_NICE];
        total.system = host_info.cpu_ticks[CPU_STATE_SYSTEM];
        total.idle = host_info.cpu_ticks[CPU_STATE_IDLE];
    }
    result.push_back(total);

    natural_t num_cpus = 0;
    processor_info_array_t cpu_info = nullptr;
    mach_msg_type_number_t num_cpu_info = 0;
    if (host_processor_info(host_port, PROCESSOR_CPU_LOAD_INFO, &num_cpus, &cpu_info, &num_cpu_info) == KERN_SUCCESS) {
        for (natural_t i = 0; i < num_cpus; ++i) {
            const auto * ticks = reinterpret_cast<unsigned *>(cpu_info + CPU_STATE_MAX * i);
            CPUStats core;
            core.user = ticks[CPU_STATE_USER];
            core.nice = ticks[CPU_STATE_NICE];
            core.system = ticks[CPU_STATE_SYSTEM];
            core.idle = ticks[CPU_STATE_IDLE];
            result.push_back(core);
        }
        vm_deallocate(mach_task_self(), (vm_address_t)cpu_info, num_cpu_info * sizeof(integer_t));
    }
    mach_port_deallocate(mach_task_self(), host_port);
#else
    std::ifstream file("/proc/stat");
    std::string line;
    while (std::getline(file, line) && line.compare(0, 3, "cpu") == 0) {
        std::istringstream iss(line);
        std::string cpu;
        CPUStats s;
        iss >> cpu >> s.user >> s.nice >> s.system >> s.idle >> s.iowait >> s.irq >> s.softirq >> s.steal;
        result.push_back(s);
    }
#endif
    if (result.empty()) {
        throw std::runtime_error("cpu statistics are not available");
    }
    return result;
}

double calculate_CPU_usage(const CPUStats& start, const CPUStats& end) {
    auto idle_of = [](const CPUStats & s) { return s.idle + s.iowait; };
    auto busy_of = [](const CPUStats & s) { return s.user + s.nice + s.system + s.irq + s.softirq + s.steal; };

    // signed: the kernel may step iowait back
    const auto idle = static_cast<int64_t>(idle_of(end) - idle_of(start));
    const auto busy = static_cast<int64_t>(busy_of(end) - busy_of(start));
    const auto total = idle + busy;
    return total > 0 ? std::clamp(100.0 * static_cast<double>(busy) / static_cast<double>(total), 0.0, 100.0) : 0.0;
}

/** Usage since the previous call, per core and by kind. Not reentrant, see network_usage(). */
json::object cpu_usage() {
    static std::vector<CPUStats> previous;
    if (previous.empty()) {
        previous = read_CPU_stats();
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
    auto current = read_CPU_stats();

    json::array usage;
    for (size_t i = 0; i < std::min(previous.size(), current.size()); i++) {
        usage.push_back(calculate_CPU_usage(previous[i], current[i]));
    }
    json::object result;
    result["cpu"] = std::move(usage);

    const CPUStats & a = previous[0];   // the whole machine
    const CPUStats & b = current[0];
    auto growth = [](uint64_t from, uint64_t to) { return to >= from ? static_cast<double>(to - from) : 0.0; };
    const double user = growth(a.user + a.nice, b.user + b.nice);
    const double system = growth(a.system + a.irq + a.softirq, b.system + b.irq + b.softirq);
    const double iowait = growth(a.iowait, b.iowait);
    const double steal = growth(a.steal, b.steal);
    const double total = user + system + iowait + steal + growth(a.idle, b.idle);
    auto percent = [total](double ticks) { return total > 0 ? 100 * ticks / total : 0.0; };
    result["user_percent"] = percent(user);
    result["system_percent"] = percent(system);
#ifndef __APPLE__   // macOS does not count these
    result["iowait_percent"] = percent(iowait);
    result["steal_percent"] = percent(steal);
#endif
    previous = std::move(current);
    return result;
}

json::value cpu_report() {
    double load[3] = {0, 0, 0};
    getloadavg(load, 3);

    json::object result = cpu_usage();
    result["uptime"] = get_uptime();
    result["loadavg"] = json::array{load[0], load[1], load[2]};
    return result;
}


json::value disk_space(const std::string & mount_point_str) {
    json::array result;
    for (const auto & path : split_list(mount_point_str.empty() ? "/" : mount_point_str, ";")) {
        struct statvfs buf;
        if (statvfs(path.c_str(), &buf) != 0) {
            std::cerr << "disk: " << path << ": " << std::strerror(errno) << "\n";
            continue;
        }
        const uint64_t total = static_cast<uint64_t>(buf.f_blocks) * buf.f_frsize;
        const uint64_t free = static_cast<uint64_t>(buf.f_bfree) * buf.f_frsize;
        const uint64_t usage = total > 0 ? (total - free) * 100 / total : 0;   // /proc and alike have no blocks
        json::object item{{"mounted", valid_utf8(path)}, {"total", total}, {"free", free}, {"usage", usage}};
        if (buf.f_files > 0) {  // btrfs and some others have no fixed number of inodes
            const uint64_t inodes = buf.f_files, inodes_free = buf.f_ffree;
            item["inodes_total"] = inodes;
            item["inodes_free"] = inodes_free;
            item["inodes_usage_percent"] = 100.0 * static_cast<double>(inodes - std::min(inodes, inodes_free))
                                         / static_cast<double>(inodes);
        }
        result.push_back(std::move(item));
    }
    return result;
}


json::value host_details() {
    Fields data;
    auto add_lines = [&data](const std::string & text) {
        for (const auto & line : split(text, "\n")) {
            auto params = split(line, ":");
            if (params.size() >= 2) {
                data.emplace_back(trim(params[0]), trim(params[1]));
            }
        }
    };
#ifdef __APPLE__
    data.emplace_back("Operating System", "macOS");
    add_lines(command_output("sw_vers"));
    data.emplace_back("Kernel", trim(command_output("uname -a")));
#else
    add_lines(command_output("hostnamectl"));
#endif
    return as_json_object(data);
}

json::value tcp_sockets() {
    json::array result;
#ifdef __APPLE__
    const std::vector<std::string> names{"Proto", "Recv-Q", "Send-Q", "Local Address", "Foreign Address", "State"};
    const auto lines = split(command_output("netstat -anp tcp"), "\n");
    const size_t first_line = 2;
#else
    const std::vector<std::string> names{"State", "Recv-Q", "Send-Q", "Local:Address:Port", "Peer:Address:Port",
                                         "Process", "Unknown1", "Unknown2m", "Unknown3"};
    auto text = command_output("ss -tlnp");
    boost::replace_all(text, " Address", ":Address");
    const auto lines = split(text, "\n");
    const size_t first_line = 0;    // the backend expects the header line as the first row
#endif
    for (size_t n = first_line; n < lines.size(); n++) {
        const auto values = split_list(lines[n], " ");
        Fields data;
        for (size_t i = 0; i < std::min(values.size(), names.size()); i++) {
            data.emplace_back(names[i], values[i]);
        }
        if (data.size() >= 5) {
            result.push_back(as_json_object(data));
        }
    }
    return fit_packet(std::move(result), "tcp");
}

json::value docker_containers() {
    const std::vector<std::string> names{"CONTAINER ID", "IMAGE", "COMMAND", "CREATED", "STATUS", "PORTS", "NAMES"};
    const auto lines = split(command_output("docker ps --no-trunc -a"), "\n");

    // Columns are as wide as their longest value, so they are found by the header.
    std::vector<size_t> starts;
    for (const auto & name : names) {
        const auto position = lines[0].find(name);
        if (position == std::string::npos) {
            throw std::runtime_error("unexpected header of 'docker ps': " + lines[0]);
        }
        starts.push_back(position);
    }

    json::array result;
    for (size_t n = 1; n < lines.size(); n++) {
        const auto & line = lines[n];
        if (line.empty()) {
            continue;
        }
        Fields data;
        for (size_t i = 0; i < names.size(); i++) {
            const auto end = i + 1 < starts.size() ? starts[i + 1] : line.size();
            const auto value = starts[i] < line.size() ? trim(line.substr(starts[i], end - starts[i])) : "";
            data.emplace_back(i == 0 ? "CONTAINER_ID" : names[i], value);
        }
        result.push_back(as_json_object(data));
    }
    return fit_packet(std::move(result), "docker");
}

/** Processes, the heaviest first. An empty filter means all of them, with the header line. */
json::value processes(const std::string & filter) {
    const std::vector<std::string> names{"PCPU", "PMEM", "PID", "PPID", "USER", "ELAPSED", "COMMAND"};
    const std::string ps = "ps -eo pcpu,pmem,pid,ppid,user,etime,command";
    const auto text = filter.empty() ? command_output(ps) : run_command(ps + " | grep " + filter).output;

    std::vector<std::pair<double, json::object>> rows;
    for (const auto & line : split(text, "\n")) {
        const auto values = split_list(line, " \t");
        if (values.size() < names.size()) {
            continue;
        }
        const auto last = names.size() - 1;
        Fields data;
        for (size_t i = 0; i < last; i++) {
            data.emplace_back(names[i], values[i]);
        }
        const std::vector<std::string> command(values.begin() + static_cast<std::ptrdiff_t>(last), values.end());
        data.emplace_back(names[last], truncate_utf8(join(command, " "), MAX_COMMAND_BYTES));

        double weight = std::max(atof(values[0].c_str()), atof(values[1].c_str()));
        if (filter.empty() && rows.empty()) {
            weight = 1e9;   // the header line stays first
        }
        rows.emplace_back(weight, as_json_object(data));
    }
    std::stable_sort(rows.begin(), rows.end(),
                     [](const auto & a, const auto & b) { return a.first > b.first; });

    json::array result;
    for (auto & row : rows) {
        result.push_back(std::move(row.second));
    }
    return fit_packet(std::move(result), filter.empty() ? "ps" : filter);
}

json::value disk_free(const std::string & mount_point_str) {
    const auto lines = split(command_output("df -l"), "\n");
    auto header = lines[0];
    boost::replace_all(header, "Mounted on", "Mounted_on");
    const auto names = split_list(header, " ");
    const auto mount_points = split_list(mount_point_str, ";");   // empty means every disk

    json::array result;
    for (size_t n = 1; n < lines.size(); n++) {
        auto values = split_list(lines[n], " ");
        if (values.size() < names.size()) {
            continue;
        }
        // The mount point is the last column (6th on Linux, 9th on macOS) and may contain blanks.
        const auto last = names.size() - 1;
        values[last] = join(std::vector<std::string>(values.begin() + static_cast<std::ptrdiff_t>(last), values.end()), " ");
        if (!mount_points.empty()
            && std::find(mount_points.begin(), mount_points.end(), values[last]) == mount_points.end()) {
            continue;
        }
        Fields data;
        for (size_t i = 0; i < names.size(); i++) {
            data.emplace_back(names[i], values[i]);
        }
        result.push_back(as_json_object(data));
    }
    return fit_packet(std::move(result), "df");
}

json::value current_date() {
    const auto milliseconds = time_current_milliseconds();
    const auto now = static_cast<time_t>(milliseconds / 1000);
    std::tm local{};
    localtime_r(&now, &local);
    char date[64], zone[64], offset[16], fraction[8];
    std::strftime(date, sizeof(date), "%Y-%m-%d %H:%M:%S", &local);
    std::strftime(zone, sizeof(zone), "%Z", &local);
    std::strftime(offset, sizeof(offset), "%z", &local);   // +0200
    std::snprintf(fraction, sizeof(fraction), ".%03d0", static_cast<int>(milliseconds % 1000));
    std::string offset_text = offset;
    if (offset_text.size() == 5) {
        offset_text.insert(3, ":");
    }
    return json::value(std::string(date) + fraction + " " + zone + " " + offset_text);
}

#ifndef __APPLE__
/** Growth of a kernel counter per second; 0 if the counter was reset. */
double rate_per_second(uint64_t from, uint64_t to, double seconds) {
    return to >= from ? static_cast<double>(to - from) / seconds : 0.0;
}

/**
 * Two samples of T: the previous call's and a fresh one. The first call waits a second between them.
 * Every metric keeps its own instance; not reentrant, see network_usage().
 */
template <typename T>
class Sampler {
public:
    explicit Sampler(std::function<T()> read) : read_(std::move(read)) {}

    /** Calls report(before, after, seconds between them). */
    template <typename Report>
    json::value sample(Report report) {
        using clock = std::chrono::steady_clock;
        if (!previous_) {
            previous_ = read_();
            previous_time_ = clock::now();
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        T current = read_();
        const auto now = clock::now();
        const double seconds = std::max(std::chrono::duration<double>(now - previous_time_).count(), 0.001);
        json::value result = report(*previous_, current, seconds);
        previous_ = std::move(current);
        previous_time_ = now;
        return result;
    }

private:
    std::function<T()> read_;
    std::optional<T> previous_;
    std::chrono::steady_clock::time_point previous_time_;
};

struct DiskStats {
    uint64_t reads = 0, read_sectors = 0, read_ms = 0;
    uint64_t writes = 0, write_sectors = 0, write_ms = 0;
    uint64_t busy_ms = 0, queue_ms = 0;
};

/** Whole devices only: partitions would count the same operations twice. */
std::map<std::string, DiskStats> read_disk_stats() {
    std::ifstream file("/proc/diskstats");
    if (!file.is_open()) {
        throw std::runtime_error("cannot open /proc/diskstats");
    }
    std::map<std::string, DiskStats> result;
    std::string line;
    while (std::getline(file, line)) {
        std::istringstream iss(line);
        std::string major, minor, name;
        uint64_t reads_merged, writes_merged, in_flight;
        DiskStats s;
        if (!(iss >> major >> minor >> name >> s.reads >> reads_merged >> s.read_sectors >> s.read_ms
                  >> s.writes >> writes_merged >> s.write_sectors >> s.write_ms
                  >> in_flight >> s.busy_ms >> s.queue_ms)) {
            continue;
        }
        const bool is_virtual = name.rfind("loop", 0) == 0 || name.rfind("ram", 0) == 0;
        std::string sys_name = name;
        boost::replace_all(sys_name, "/", "!");
        std::error_code ec;
        if (!is_virtual && s.reads + s.writes > 0 && std::filesystem::exists("/sys/block/" + sys_name, ec)) {
            result[name] = s;
        }
    }
    return result;
}

json::value disk_io() {
    static Sampler<std::map<std::string, DiskStats>> sampler(read_disk_stats);
    return sampler.sample([](const auto & before, const auto & after, double seconds) {
        constexpr uint64_t sector = 512;    // the unit of /proc/diskstats on any device
        json::array result;
        for (const auto & [name, b] : after) {
            const auto found = before.find(name);
            if (found == before.end()) {
                continue;
            }
            const DiskStats & a = found->second;
            const double reads = rate_per_second(a.reads, b.reads, seconds);
            const double writes = rate_per_second(a.writes, b.writes, seconds);
            const double wait_ms = rate_per_second(a.read_ms, b.read_ms, seconds)
                                 + rate_per_second(a.write_ms, b.write_ms, seconds);
            result.push_back({
                {"name", valid_utf8(name)},
                {"read_bytes_per_s", rate_per_second(a.read_sectors * sector, b.read_sectors * sector, seconds)},
                {"write_bytes_per_s", rate_per_second(a.write_sectors * sector, b.write_sectors * sector, seconds)},
                {"reads_per_s", reads},
                {"writes_per_s", writes},
                {"await_ms", reads + writes > 0 ? wait_ms / (reads + writes) : 0.0},
                {"busy_percent", std::min(rate_per_second(a.busy_ms, b.busy_ms, seconds) / 10, 100.0)},
                {"queue_depth", rate_per_second(a.queue_ms, b.queue_ms, seconds) / 1000}});
        }
        return json::value(std::move(result));
    });
}

struct Pressure {
    double some_avg10 = 0, full_avg10 = 0;
    uint64_t some_us = 0, full_us = 0;
};

std::map<std::string, Pressure> read_pressure() {
    std::map<std::string, Pressure> result;
    for (const std::string name : {"cpu", "memory", "io"}) {
        std::ifstream file("/proc/pressure/" + name);
        std::string line;
        while (std::getline(file, line)) {
            char kind[8];
            double avg10;
            unsigned long long total;
            if (std::sscanf(line.c_str(), "%7s avg10=%lf avg60=%*f avg300=%*f total=%llu", kind, &avg10, &total) != 3) {
                continue;
            }
            auto & pressure = result[name];
            if (std::string(kind) == "some") {
                pressure.some_avg10 = avg10;
                pressure.some_us = total;
            } else {
                pressure.full_avg10 = avg10;
                pressure.full_us = total;
            }
        }
    }
    if (result.empty()) {
        throw std::runtime_error("no /proc/pressure: needs Linux 4.20+, some systems also need the psi=1 boot option");
    }
    return result;
}

/** Share of time when some or all of the tasks were waiting for a resource. */
json::value pressure_stall() {
    static Sampler<std::map<std::string, Pressure>> sampler(read_pressure);
    return sampler.sample([](const auto & before, const auto & after, double seconds) {
        json::array result;
        for (const auto & [name, b] : after) {
            const auto found = before.find(name);
            if (found == before.end()) {
                continue;
            }
            // microseconds per second -> percent, over the whole interval between packets
            auto percent = [seconds](uint64_t from, uint64_t to) {
                return std::min(rate_per_second(from, to, seconds) / 10000, 100.0);
            };
            json::object item;
            item["name"] = name;
            item["some_percent"] = percent(found->second.some_us, b.some_us);
            item["some_avg10_percent"] = b.some_avg10;
            if (name != "cpu") {    // has no meaning for the CPU of a whole machine
                item["full_percent"] = percent(found->second.full_us, b.full_us);
                item["full_avg10_percent"] = b.full_avg10;
            }
            result.push_back(std::move(item));
        }
        return json::value(std::move(result));
    });
}

std::map<std::string, uint64_t> read_vmstat() {
    std::ifstream file("/proc/vmstat");
    std::map<std::string, uint64_t> result;
    std::string name;
    uint64_t value;
    while (file >> name >> value) {
        if (name == "pswpin" || name == "pswpout" || name == "pgmajfault" || name == "oom_kill") {
            result[name] = value;
        }
    }
    if (result.empty()) {
        throw std::runtime_error("cannot read /proc/vmstat");
    }
    return result;
}

json::value memory_events() {
    static Sampler<std::map<std::string, uint64_t>> sampler(read_vmstat);
    return sampler.sample([](auto & before, auto & after, double seconds) {
        const auto page = static_cast<double>(sysconf(_SC_PAGESIZE));
        json::object result;
        // a kernel may lack some of the counters
        auto add_rate = [&](const char * field, const char * counter, double unit) {
            if (after.count(counter) && before.count(counter)) {
                result[field] = rate_per_second(before.at(counter), after.at(counter), seconds) * unit;
            }
        };
        add_rate("swap_in_bytes_per_s", "pswpin", page);
        add_rate("swap_out_bytes_per_s", "pswpout", page);
        add_rate("major_faults_per_s", "pgmajfault", 1);
        if (after.count("oom_kill") && before.count("oom_kill")) {
            const uint64_t from = before.at("oom_kill"), to = after.at("oom_kill");
            result["oom_kills"] = to >= from ? to - from : 0;   // since the previous packet
            result["oom_kills_total"] = to;                     // since boot: survives a lost packet
        }
        return json::value(std::move(result));
    });
}
#endif

/** Whether the TCP port accepts connections. */
bool is_port_open(const std::string & host, const std::string & port, std::chrono::milliseconds timeout) {
    boost::asio::io_context ioc;
    boost::asio::ip::tcp::resolver resolver(ioc);
    boost::asio::ip::tcp::socket socket(ioc);
    bool connected = false;
    resolver.async_resolve(host, port, [&](boost::system::error_code ec, auto endpoints) {
        if (ec) return;
        boost::asio::async_connect(socket, endpoints, [&](boost::system::error_code connect_ec, const auto &) {
            connected = !connect_ec;
        });
    });
    ioc.run_for(timeout);
    return connected;
}

json::value iftop_usage(const std::string & filename) {
    std::ifstream file(filename);
    if (!file.is_open()) {
        throw std::runtime_error("cannot open " + filename + ", is iftop-report.sh running?");
    }

    const std::vector<std::string> tx_names{"-", "-", "IP", "TXRX", "2sec", "10sec", "40sec", "cumulative"};
    const std::vector<std::string> rx_names{"-", "IP", "TXRX", "2sec", "10sec", "40sec", "cumulative"};
    const std::vector<std::string> total_names{"2sec", "10sec", "40sec"};

    auto unpack = [](const std::vector<std::string> & values, const std::vector<std::string> & names,
                     const std::string & direction) {
        json::array items;
        for (size_t i = 0; i < std::min(values.size(), names.size()); i++) {
            if (names[i] != "-") {
                items.push_back(as_json_object({{names[i], names[i] == "TXRX" ? direction : values[i]}}));
            }
        }
        return items;
    };

    json::array result;
    int section = 0;
    bool is_tx = true;
    std::string line;
    while (std::getline(file, line)) {
        if (line.size() > 2 && line[0] == '=') {
            break;
        }
        if (line.size() > 2 && line[0] == '-') {
            section++;
            continue;
        }
        if (section == 1) {
            result.push_back(is_tx ? unpack(split(line, " "), tx_names, "TX")
                                   : unpack(split(line, " "), rx_names, "RX"));
            is_tx = !is_tx;
        } else if (section >= 2) {
            const auto parts = split(line, ":");
            if (parts.size() > 1) {
                json::object total;
                total[valid_utf8(trim(parts[0]))] = unpack(split(parts[1], " "), total_names, "");
                result.push_back(std::move(total));
            }
        }
    }
    return fit_packet(std::move(result), "iftop");
}

// [AI-NEW] TCP session: async write queue + disconnect detection via read loop.
// Each connected client gets its own TcpSession; messages are pushed via deliver().
class TcpSession : public std::enable_shared_from_this<TcpSession> {
public:
    explicit TcpSession(boost::asio::ip::tcp::socket socket)
        : socket_(std::move(socket)) {}

    void start() {
        do_read();
    }

    // [AI-NEW] Queue a message for delivery. Thread-safe only when called from
    // the TcpServer's io_context (i.e., via boost::asio::post).
    void deliver(const std::string& msg) {
        if (!socket_.is_open()) return;
        if (queued_bytes_ + msg.size() > MAX_QUEUED_BYTES) {
            std::cerr << "TCP client is too slow, disconnected\n";
            close();
            return;
        }
        queued_bytes_ += msg.size() + 1;
        bool idle = write_queue_.empty();
        write_queue_.push_back(msg + "\n");
        if (idle) do_write();
    }

private:
    static constexpr size_t MAX_QUEUED_BYTES = 8 * 1024 * 1024;

    void close() {
        boost::system::error_code ec;
        socket_.close(ec);
    }

    // [AI-NEW] Read loop solely to detect client disconnect.
    void do_read() {
        auto self = shared_from_this();
        socket_.async_read_some(boost::asio::buffer(read_buf_),
            [this, self](boost::system::error_code ec, std::size_t) {
                if (!ec) do_read();
                // on error the session shared_ptr is released → cleaned up by TcpServer
            });
    }

    // [AI-NEW] Sequential async writes: start next write only after current completes.
    void do_write() {
        auto self = shared_from_this();
        boost::asio::async_write(socket_,
            boost::asio::buffer(write_queue_.front()),
            [this, self](boost::system::error_code ec, std::size_t) {
                if (!ec) {
                    queued_bytes_ -= write_queue_.front().size();
                    write_queue_.pop_front();
                    if (!write_queue_.empty()) do_write();
                } else {
                    close();
                }
            });
    }

    boost::asio::ip::tcp::socket socket_;
    std::deque<std::string>      write_queue_;
    size_t                       queued_bytes_ = 0;
    std::array<char, 64>         read_buf_;
};

// [AI-NEW] TCP server: owns its own io_context and thread so it does not
// interfere with the main io_context that Agent/UDP runs on.
// Call broadcast() from any thread — it posts to the server's io_context.
class TcpServer {
public:
    TcpServer(const boost::asio::ip::address & address, unsigned short port)
        : acceptor_(ioc_, {address, port}) {
        do_accept();
        thread_ = std::thread([this]{ run(); });
        std::cout << "TCP Server listening on " << address << ":" << port << "\n";
    }

    ~TcpServer() {
        ioc_.stop();
        if (thread_.joinable()) thread_.join();
    }

    // [AI-NEW] Send message to all currently connected TCP clients.
    void broadcast(const std::string& message) {
        boost::asio::post(ioc_, [this, message]() {
            // purge expired (disconnected) sessions
            sessions_.erase(
                std::remove_if(sessions_.begin(), sessions_.end(),
                    [](const std::weak_ptr<TcpSession>& wp) { return wp.expired(); }),
                sessions_.end());
            for (auto& wp : sessions_) {
                if (auto sp = wp.lock()) sp->deliver(message);
            }
        });
    }

private:
    // An exception leaving a thread aborts the whole agent, so none may leave this one.
    void run() {
        while (true) {
            try {
                ioc_.run();
                return;
            } catch (const std::exception & e) {
                std::cerr << "TCP server error: " << e.what() << "\n";
            }
        }
    }

    // [AI-NEW] Accept loop: keep accepting new TCP connections.
    void do_accept() {
        acceptor_.async_accept(
            [this](boost::system::error_code ec, boost::asio::ip::tcp::socket socket) {
                if (ec == boost::asio::error::operation_aborted) return;
                if (ec) {
                    // e.g. out of file descriptors: do not spin at 100% CPU
                    std::cerr << "TCP accept error: " << ec.message() << "\n";
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                } else {
                    // the client may already be gone, then there is no remote endpoint
                    boost::system::error_code peer_ec;
                    auto peer = socket.remote_endpoint(peer_ec);
                    std::cout << "TCP client connected from "
                              << (peer_ec ? std::string("unknown") : peer.address().to_string()) << "\n";
                    auto session = std::make_shared<TcpSession>(std::move(socket));
                    sessions_.push_back(session);
                    session->start();
                }
                do_accept();
            });
    }

    boost::asio::io_context                      ioc_;       // [AI-NEW] must be declared before acceptor_
    boost::asio::ip::tcp::acceptor               acceptor_;
    std::vector<std::weak_ptr<TcpSession>>       sessions_;
    std::thread                                  thread_;    // [AI-NEW] must be declared last
};


#ifdef USESSL
/**
 * Posts one message to a Slack webhook; throws if it was not accepted within SLACK_TIMEOUT.
 * The certificate must be valid for the host: the webhook path is a secret and must not reach
 * anyone else.
 */
constexpr const char * SLACK_HOST = "hooks.slack.com";
constexpr std::chrono::seconds SLACK_TIMEOUT{10};

boost::asio::awaitable<void> post_to_slack(ssl::context & context, std::string target, std::string body) {
    using boost::asio::use_awaitable;
    const auto executor = co_await boost::asio::this_coro::executor;

    beast::ssl_stream<beast::tcp_stream> stream(executor, context);
    stream.set_verify_mode(ssl::verify_peer);
    stream.set_verify_callback(ssl::host_name_verification(SLACK_HOST));
    // SNI: the server chooses its certificate by this name
    if (!SSL_set_tlsext_host_name(stream.native_handle(), SLACK_HOST)) {
        throw std::runtime_error("cannot set the TLS server name");
    }

    boost::asio::ip::tcp::resolver resolver(executor);
    const auto endpoints = co_await resolver.async_resolve(SLACK_HOST, "https", use_awaitable);
    co_await beast::get_lowest_layer(stream).async_connect(endpoints, use_awaitable);
    co_await stream.async_handshake(ssl::stream_base::client, use_awaitable);

    http::request<http::string_body> request{http::verb::post, target, 11};
    request.set(http::field::host, SLACK_HOST);
    request.set(http::field::user_agent, BOOST_BEAST_VERSION_STRING);
    request.set(http::field::content_type, "application/json");
    request.set(http::field::connection, "close");
    request.body() = std::move(body);
    request.prepare_payload();
    co_await http::async_write(stream, request, use_awaitable);

    beast::flat_buffer buffer;
    http::response<http::string_body> response;
    co_await http::async_read(stream, buffer, response, use_awaitable);
    if (response.result() != http::status::ok) {
        throw std::runtime_error("answered " + std::to_string(response.result_int()) + " "
                                 + truncate_utf8(response.body(), 200));
    }
    // The answer is complete, so the connection is dropped without waiting for a TLS shutdown.
}

void send_to_slack(const std::string & target, const std::string & message) {
    ssl::context context{ssl::context::tls_client};
    context.set_options(ssl::context::default_workarounds | ssl::context::no_tlsv1 | ssl::context::no_tlsv1_1);
    context.set_default_verify_paths();
    // A static build looks for certificates where Debian keeps them; this is the place of RHEL and Amazon Linux.
    boost::system::error_code no_such_file;
    context.load_verify_file("/etc/pki/tls/certs/ca-bundle.crt", no_such_file);

    boost::asio::io_context ioc;
    bool done = false;
    std::exception_ptr error;
    boost::asio::co_spawn(ioc,
                          post_to_slack(context, target, json::serialize(json::object{{"text", valid_utf8(message)}})),
                          [&](std::exception_ptr e) { done = true; error = e; });

    const auto deadline = std::chrono::steady_clock::now() + SLACK_TIMEOUT;
    while (!done && !stopping && std::chrono::steady_clock::now() < deadline) {
        ioc.run_for(std::chrono::milliseconds(200));
    }
    if (!done) {
        throw std::runtime_error(stopping ? "interrupted" : "timed out");
    }
    if (error) {
        std::rethrow_exception(error);
    }
}
#endif

struct ActionSpec {
    std::string name;
    unsigned period_sec;
    std::string params;     // the text in [...]
};

/** Parses "cpu:5,df:120[/;/data],hostinfo". Runs before daemonize(), while stderr is still open. */
std::vector<ActionSpec> parse_actions(const std::string & text, unsigned default_period_sec) {
    static const std::set<std::string> known{
        "disk", "docker", "ps", "df", "tcp", "net", "memory", "hostinfo", "iftop",
        "host", "date", "python", "xtest", "cpu", "dailyreport", "diskio", "psi", "vmstat"};

    std::vector<ActionSpec> result;
    for (auto item : split_list(text, ",")) {
        ActionSpec spec{"", default_period_sec, ""};

        // brackets first: their content may have colons of its own
        const auto open = item.find('[');
        if (open != std::string::npos) {
            const auto close = item.find(']', open);
            spec.params = item.substr(open + 1, close == std::string::npos ? close : close - open - 1);
            item.resize(open);
        }
        const auto colon = item.find(':');
        spec.name = trim(item.substr(0, colon));
        if (colon != std::string::npos) {
            spec.period_sec = static_cast<unsigned>(std::max(atoi(item.c_str() + colon + 1), 0));
        }
        spec.period_sec = std::max(spec.period_sec, 1u);

        if (spec.name == "xtext") {     // an old misspelling
            spec.name = "xtest";
        }
        if (spec.name == "kill_cpu" || spec.name == "kill_mem") {
            std::cerr << "ERROR: '" << spec.name << "' is disabled: it is not implemented safely yet, "
                      << "no process will be killed. Other actions continue.\n";
            continue;
        }
        if (known.count(spec.name) == 0) {
            std::cerr << "ERROR: unknown action '" << spec.name << "' is ignored.\n";
            continue;
        }
#ifdef __APPLE__
        if (spec.name == "diskio" || spec.name == "psi" || spec.name == "vmstat") {
            std::cerr << "ERROR: action '" << spec.name << "' is ignored: it works only on Linux.\n";
            continue;
        }
#endif
        if (std::any_of(result.begin(), result.end(), [&](const auto & s) { return s.name == spec.name; })) {
            std::cerr << "ERROR: action '" << spec.name << "' is repeated, only the first one is used.\n";
            continue;
        }
        result.push_back(std::move(spec));
    }
    return result;
}

/**
 * Every metric has its own timer on the io_context and is collected in a worker thread, so a slow
 * command delays neither the other metrics nor the sending. The timer is armed again only after the
 * metric has been collected: one metric never runs twice at the same time.
 * The socket is used only from the io_context thread.
 */
class Agent {
private:
    using clock = std::chrono::steady_clock;

    struct Metric {
        std::string name;
        std::chrono::seconds period;
        std::function<json::value()> collect;
        boost::asio::steady_timer timer;
        clock::time_point next;
    };

    boost::asio::io_context & ioc_;
    boost::asio::ip::udp::endpoint endpoint_;
    boost::asio::ip::udp::socket socket_;
    std::string slack_app_url_;
    bool print_sent_message_;
    TcpServer* tcp_server_;  // [AI-NEW] optional TCP server; nullptr = TCP disabled
    std::vector<std::unique_ptr<Metric>> metrics_;

#ifdef USESSL
    std::mutex slack_mutex_;    // workers share the members below
    clock::time_point slack_retry_at_{};
    std::unordered_map<std::string, std::time_t> message_sent_map_;
#endif
    boost::asio::thread_pool workers_{2};   // last member: stops before the rest is destroyed

public:
    Agent(boost::asio::io_context& ioc,
          const boost::asio::ip::address& multicast_address,
          short unsigned port,
          const std::vector<ActionSpec> & actions,
          const std::string & iftop_file,
          const std::string & slack_app_url,
          bool print_sent_message,
          TcpServer* tcp_server = nullptr)  // [AI-NEW]
            : ioc_(ioc)
            , endpoint_{multicast_address, port}
            , socket_{ioc, endpoint_.protocol()}
            , slack_app_url_{slack_app_url}
            , print_sent_message_{print_sent_message}
            , tcp_server_{tcp_server} {  // [AI-NEW]

#ifdef __APPLE__
        // macOS limits a datagram to the send buffer, which is 9216 bytes by default.
        boost::system::error_code buffer_ec;
        socket_.set_option(boost::asio::socket_base::send_buffer_size(65535), buffer_ec);
        if (buffer_ec) {
            std::cerr << "Cannot enlarge UDP send buffer: " << buffer_ec.message() << "\n";
        }
#endif
        std::cout << "Version: " << VERSION << "\n";
        std::cout << "Statistics endpoint: " << multicast_address << ":" << port << "\n";
        std::cout << "Requested statistics:\n";
        for (const auto & action : actions) {
            std::cout << "  " << action.name << ": " << action.period_sec << " seconds";
            if (!action.params.empty()) {
                std::cout << "\t[" << action.params << "]";
            }
            std::cout << "\n";
        }
        std::cout << std::flush;

        // The first packet tells the backend at once that the host is up.
        send_message(inject_common_data("cpu", cpu_report()));

        for (const auto & action : actions) {
            const bool is_report = action.name == "dailyreport";
            metrics_.push_back(std::make_unique<Metric>(Metric{
                action.name,
                std::chrono::seconds(is_report ? 60 : action.period_sec),
                make_collector(action, iftop_file),
                boost::asio::steady_timer(ioc_),
                clock::now() + std::chrono::seconds(1)}));
            schedule(*metrics_.back());
        }
    }

    ~Agent() {
        stopping = true;
        workers_.stop();
        workers_.join();
    }

private:
    std::function<json::value()> make_collector(const ActionSpec & action, const std::string & iftop_file) {
        const auto & name = action.name;
        const auto params = action.params;
        if (name == "cpu")          return cpu_report;
        if (name == "net")          return network_usage;
        if (name == "memory")       return get_memory_info;
        if (name == "disk")         return [params] { return disk_space(params); };
        if (name == "df")           return [params] { return disk_free(params); };
        if (name == "hostinfo")     return host_details;
        if (name == "tcp")          return tcp_sockets;
        if (name == "docker")       return docker_containers;
        if (name == "date")         return current_date;
#ifndef __APPLE__
        if (name == "diskio")       return disk_io;
        if (name == "psi")          return pressure_stall;
        if (name == "vmstat")       return memory_events;
#endif
        if (name == "ps")           return [] { return processes(""); };
        if (name == "python")       return [] { return processes("python"); };
        if (name == "xtest")        return [] { return processes("XTEST"); };
        if (name == "iftop")        return [iftop_file] { return iftop_usage(iftop_file); };
        if (name == "host")         return [this, params] { return check_hosts(params); };
        if (name == "dailyreport")  return [this, params] { return daily_report(params); };
        throw std::logic_error("no collector for " + name);
    }

    void schedule(Metric & metric) {
        metric.timer.expires_at(metric.next);
        metric.timer.async_wait([this, &metric](const boost::system::error_code & ec) {
            if (!ec) {
                boost::asio::post(workers_, [this, &metric] { collect(metric); });
            }
        });
    }

    /** Worker thread. A failed metric is logged and skipped, never sent as a broken packet. */
    void collect(Metric & metric) {
        std::string message;
        try {
            auto data = metric.collect();
            if (!data.is_null()) {
                message = inject_common_data(metric.name, std::move(data));
            }
        } catch (const std::exception & e) {
            if (!stopping) {
                std::cerr << metric.name + ": " + e.what() + "\n";
            }
        }
        boost::asio::post(ioc_, [this, &metric, message = std::move(message)] {
            if (!message.empty()) {
                send_message(message);
            }
            // Late: skip the missed turns, rates over a tiny interval would be noise.
            metric.next += metric.period;
            if (const auto now = clock::now(); metric.next <= now) {
                metric.next = now + metric.period;
            }
            schedule(metric);
        });
    }

    void send_message(const std::string & message) {
        if (print_sent_message_) {
            std::cout << message << "\n\n" << std::flush;
        }
        boost::system::error_code ec;
        socket_.send_to(boost::asio::buffer(message), endpoint_, 0, ec);
        if (ec) {
            std::cerr << "UDP send error (" << message.size() << " bytes): " << ec.message() << "\n";
        }
        if (tcp_server_) tcp_server_->broadcast(message);  // [AI-NEW]
    }

    json::value check_hosts(const std::string & hosts) {
        Fields status;
        for (const auto & host : split_list(hosts, ";")) {
            const bool is_up = is_port_open(host, "22", std::chrono::seconds(1));
            status.emplace_back(host, is_up ? "OK" : "ERROR");
#ifdef USESSL
            if (!is_up) {
                notify_slack(":fire: :fire: :fire: *ERROR* HOST " + host + " *DOWN*", DEBOUNCE_TIME_SEC);
            }
#endif
        }
        return json::array{as_json_object(status)};
    }

    /** Checked every minute; sends nothing over UDP. */
    json::value daily_report([[maybe_unused]] const std::string & utc_time) {
#ifdef USESSL
        const auto parts = split(utc_time, "-");
        const std::time_t now = std::time(nullptr);
        std::tm utc{};
        gmtime_r(&now, &utc);
        if (parts.size() == 2 && utc.tm_hour == atoi(parts[0].c_str()) && utc.tm_min >= atoi(parts[1].c_str())) {
            notify_slack(":large_green_circle: *HOST AGENT OK* Host: [" + get_hostname() + "]", 60 * 60 * 24);
        }
#endif
        return nullptr;
    }

#ifdef USESSL
    /** Slack being unavailable must not cost the metric itself. */
    void notify_slack(const std::string & message, int interval_sec) {
        if (slack_app_url_.empty()) {
            return;
        }
        std::lock_guard lock(slack_mutex_);
        const auto now = std::time(nullptr);
        const auto sent = message_sent_map_.find(message);
        if (sent != message_sent_map_.end() && now - sent->second < interval_sec) {
            return;
        }
        if (clock::now() < slack_retry_at_) {
            return;     // the message is not lost: its check repeats while the problem lasts
        }
        try {
            send_to_slack(slack_app_url_, message);
            message_sent_map_[message] = now;
        } catch (const std::exception & e) {
            // Every attempt may take SLACK_TIMEOUT, and it delays the check that sends it.
            slack_retry_at_ = clock::now() + std::chrono::minutes(1);
            std::cerr << std::string("Slack: ") + e.what() + "\n";
        }
    }
#endif
};

void usage_massage(const char * pname, const char * example) {
    std::cerr << "VERSION: [" << VERSION  << "]\n";
    std::cerr << "USAGE:" << pname << " <multicast group / UDP IP > <port> <default_timeout_sec> [--apikey= API_KEY] [--actions=\"cpu:N,disk:N[<mount1;mount2;..>],df:N[<mount1;..>],ps:N,python:N,iftop:N,hostinfo:N,docker:N,diskio:N,psi:N,vmstat:N\", ...] [--tcpport=<port>] [--tcphost=127.0.0.1] [-d | -p]\n";  // [AI-NEW] --tcpport
    std::cerr << "FULL EXAMPLE: " << pname << " 127.0.0.1 6666 60 --actions=" << example << " --tcpport=7777\n";  // [AI-NEW]
}

int main(int argc, char* argv[]) {
    auto params = "\"cpu:5,disk:120[/],df:120[/;/data],dailyreport[7-00],ps:30,net:20,memory:30,python:30,tcp:30,hostinfo,docker:120"
#ifndef __APPLE__
                  ",diskio:30,psi:30,vmstat:30"
#endif
                  "\"";
    auto apikey = "";
    auto securekey = "";
    auto slack_path = "";
    auto sysroot = "/";
    try {
        if (argc == 2 && std::string(argv[1]) == "--version") {
            std::cout << VERSION << "\n";
            return EXIT_SUCCESS;
        }
        if (argc < 4) {
            usage_massage(argv[0], params);
            return EXIT_FAILURE;
        }
        // Unlike --apikey, the environment is not shown by `ps`, which this agent also broadcasts.
        if (const char * key = std::getenv("SYSMON_APIKEY"); key != nullptr && *key != '\0') {
            APP_KEY = key;
        }
        if (const char * path = std::getenv("SYSMON_SLACKPATH"); path != nullptr) {
            SLACK_PATH = path;
        }
        auto address = argv[1];
        auto port = argv[2];
        auto timeout_sec = argv[3];
        bool need_daemonize = false;
        bool self_print = false;
        std::string tcp_host = "127.0.0.1";  // packets carry the appkey and command lines
        int  tcp_port = 0;  // [AI-NEW] 0 = TCP server disabled

        for (auto i=4; i<argc; i++) {
            if(std::string(argv[i]).find("--actions=") == 0) {
                params = argv[i];
                continue;
            }
            if(std::string(argv[i]).find("--apikey=") == 0) {
                apikey = argv[i] + strlen("--apikey=");
                APP_KEY = std::string(apikey);
                continue;
            }
            if(std::string(argv[i]).find("--securekey=") == 0) {
                securekey = argv[i] + strlen("--securekey=");
                CRYPTO_KEY = std::string(argv[i] + strlen("--securekey="));
                continue;
            }
            if(std::string(argv[i]).find("--slackpath=") == 0) {
                slack_path = argv[i] + strlen("--slackpath=");
                SLACK_PATH = std::string(slack_path);
                continue;
            }
            if(std::string(argv[i]).find("--sysroot=") == 0) {
                sysroot = argv[i] + strlen("--sysroot=");
                SYSTEM_ROOT = std::string(sysroot);
                continue;
            }

            if(std::string(argv[i]).find("--tcphost=") == 0) {
                tcp_host = argv[i] + strlen("--tcphost=");
                continue;
            }
            if(std::string(argv[i]).find("--tcpport=") == 0) {  // [AI-NEW]
                tcp_port = atoi(argv[i] + strlen("--tcpport="));
                continue;
            }
            if (std::string(argv[i]) == "-d") {
                need_daemonize = true;
                continue;
            }
            if (std::string(argv[i]) == "-p") {
                self_print = true;
                continue;
            }
            std::cout << "unrecognised key '" << std::string(argv[i]) << "'\n";
            usage_massage(argv[0], params);
            return EXIT_FAILURE;
        }

        std::cout << "\"" << argv[0] << "\" started. Version: " << VERSION << "\n";
        std::cout << "address: [" << address << "]   port: [" << port << "] default timeout: [" << timeout_sec << "] sec; " <<  params << "\n";

#ifndef USESSL
        if (!SLACK_PATH.empty()) {
            std::cerr << "ERROR: Slack notifications need a build with ./compile.sh -DUSE_SSL=ON\n";
        }
#endif
        // Both before daemonize(): it closes stderr and changes the working directory.
        std::string actions_text = params;
        if (actions_text.rfind("--actions=", 0) == 0) {
            actions_text.erase(0, strlen("--actions="));
        }
        boost::erase_all(actions_text, "\"");
        const auto actions = parse_actions(actions_text, static_cast<unsigned>(std::max(atoi(timeout_sec), 1)));
        const auto iftop_file = std::filesystem::absolute("iftop-result.txt").string();

        if (need_daemonize) {
            std::cout << "Run as daemon...\n";
            daemonize();
        }

        boost::asio::io_context ioc;

        boost::asio::signal_set signals(ioc, SIGINT, SIGTERM);
        signals.async_wait([&ioc](const boost::system::error_code & ec, int) {
            if (!ec) {
                stopping = true;
                ioc.stop();
            }
        });

        // [AI-NEW] Optionally start TCP server (runs in its own thread/io_context).
        std::unique_ptr<TcpServer> tcp_server;
        if (tcp_port > 0) {
            tcp_server = std::make_unique<TcpServer>(boost::asio::ip::make_address(tcp_host), (unsigned short)tcp_port);
        }

        Agent agent(ioc,
                     boost::asio::ip::make_address(address),
                     (short unsigned)atoi(port),
                     actions,
                     iftop_file,
                     SLACK_PATH,
                     self_print,
                     tcp_server.get());  // [AI-NEW]
        ioc.run();
    }
    catch (std::exception& e) {
        std::cerr << "std::exception: " << e.what() << '\n';
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

/*
sudo apt-get update
sudo apt-get install libssl-dev
g++ -o https_post https_post.cpp -lboost_system -lboost_filesystem -lssl -lcrypto -lboost_thread -lpthread
*
**/
