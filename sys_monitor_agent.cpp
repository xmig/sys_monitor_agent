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

#include <fstream>
#include <sstream>
#include <utility>
#include <vector>
#include <algorithm>
#include <numeric>
#include <utility>
#include <boost/algorithm/string.hpp>
#include <boost/asio.hpp>
#include <boost/unordered_map.hpp>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <array>
#include <deque>
#include <memory>


#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/version.hpp>

// [AI] USESSL отключён по умолчанию. Без него: нет Slack-уведомлений, нет проверки хостов
// [AI] в реальном времени (блок `host` всегда возвращает статус "OK" без реальной проверки).
// [AI] Для включения: cmake -DUSE_SSL=ON (или g++ -DUSESSL ... -lssl -lcrypto).
#ifdef USESSL
#include <openssl/rand.h>
#include <boost/asio/ssl.hpp>
#include <boost/beast/ssl.hpp>
namespace ssl = boost::asio::ssl;
#endif

namespace beast = boost::beast;
namespace http = beast::http;

typedef unsigned long int ulong;

std::string VERSION = "1.14.2 (free) tcp host dailyreport hostinfo iftop xtext kill_mem";
int DEBOUNCE_TIME_SEC = 10 * 60;

std::string APP_KEY = "NEWTESTKEY";
std::string CRYPTO_KEY = "";
std::string SLACK_PATH = "";
std::string SYSTEM_ROOT = "/";

std::string get_app_key() {
    return APP_KEY;
}

void signalHandler(int signal) {
    exit(EXIT_SUCCESS);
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

    signal(SIGTERM, signalHandler);
    signal(SIGINT, signalHandler);
}

#ifdef USESSL
class SlackStatusSender {
private:
    boost::asio::io_context ioc_;
    ssl::context ctx_;
    boost::asio::ip::tcp::resolver resolver_;
    std::string hostname_;
    std::string target_;
    boost::asio::ip::basic_resolver_results<boost::asio::ip::tcp> host_resolved_;
public:
    SlackStatusSender(const std::string hostname, const std::string target)
            :ioc_{}
            ,ctx_{ssl::context::tlsv12_client}
            ,resolver_(ioc_)
            ,hostname_{hostname}
            ,target_{target} {
        ctx_.set_default_verify_paths();
        host_resolved_ = resolver_.resolve(hostname, "https");
    }

    void send(const std::string & message)  {

        beast::ssl_stream<beast::tcp_stream> stream_(ioc_, ctx_);
        auto _ = beast::get_lowest_layer(stream_).connect(host_resolved_);
        stream_.handshake(ssl::stream_base::client);

        http::request<http::string_body> req{http::verb::post, target_, 11};
        req.set(http::field::host, hostname_);
        req.set(http::field::user_agent, BOOST_BEAST_VERSION_STRING);
        req.set(http::field::content_type, "application/json");

        req.body() = "{\"text\":" "\"" + message + "\"}";

        req.prepare_payload();

        http::write(stream_, req);

        beast::flat_buffer buffer;
        http::response<http::dynamic_body> res;
        http::read(stream_, buffer, res);

        beast::error_code ec;
        stream_.shutdown(ec);
    }
};
#endif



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

uint64_t time_current_seconds() {
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

uint64_t time_current_milliseconds() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

void
tick(boost::asio::steady_timer& timer, int seconds)
{
    timer.expires_after(std::chrono::seconds(seconds));
    std::cout << "tick:: " << time_current_milliseconds() << std::endl;
    timer.async_wait([&, seconds](auto) { tick(timer, seconds); });
}


std::string exec_command(const char * cmd) {
    std::string result;

    std::unique_ptr<FILE, int(*)(FILE*)> pipe(popen(cmd, "r"), static_cast<int(*)(FILE*)>(pclose));
    if (!pipe) {
        throw std::runtime_error("Cannot run command [" + std::string(cmd) + "]");
    }

    for (std::array<char, 1024> buffer{}; fgets(buffer.data(), buffer.size() - 1, pipe.get()) != nullptr;) {
        result += std::string(buffer.data());
    }
    return result;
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


std::string join(const std::vector<std::string> & parts, const std::string & delemiter) {
    if (parts.empty()) {
        return "";
    }
    return std::accumulate(std::next(parts.begin()), parts.end(), parts[0],
                           [&delemiter](std::string a, std::string b) {
                               return a + delemiter + b;
                           }
    );
}

std::vector<std::string> split(const std::string & line, const std::string & separator) {
    std::vector<std::string> result;
    boost::split(result, line, boost::is_any_of(separator), boost::token_compress_on);

    return result;
}

std::vector<std::string> split_trim(const std::string & line, const std::string & separator) {
    std::vector<std::string> result;
    boost::split(result, line, boost::is_any_of(separator), boost::token_compress_on);
    return result;
}

std::string json_escape(const std::string & value) {
    std::string result;
    result.reserve(value.size());
    for (unsigned char c : value) {
        if (c == '"' || c == '\\') {
            result += '\\';
            result += static_cast<char>(c);
        } else if (c < 0x20) {
            char code[7];
            std::snprintf(code, sizeof(code), "\\u%04x", static_cast<unsigned>(c));
            result += code;
        } else {
            result += static_cast<char>(c);
        }
    }
    return result;
}

/** Cuts to max_bytes without splitting a UTF-8 character: the receiver decodes packets strictly. */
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

// The largest IPv4 UDP payload, and what remains of it for "data" after the common fields.
constexpr size_t MAX_UDP_PAYLOAD = 65507;
constexpr size_t MAX_DATA_BYTES = MAX_UDP_PAYLOAD - 1024;
constexpr size_t MAX_COMMAND_BYTES = 500;   // the backend stores no more than this

/** Joins rows into a JSON array that fits one datagram; put the important rows first. */
std::string rows_as_json_array(const std::vector<std::string> & rows, const std::string & action) {
    std::string result = "[";
    size_t used = 0;
    for (; used < rows.size(); ++used) {
        if (result.size() + rows[used].size() + 2 > MAX_DATA_BYTES) {
            break;
        }
        if (used > 0) {
            result += ",";
        }
        result += rows[used];
    }
    if (used < rows.size()) {
        std::cerr << action << ": packet is full, " << rows.size() - used
                  << " of " << rows.size() << " rows dropped\n";
    }
    return result + "]";
}

std::string as_json_string(std::vector<std::pair<std::string, std::string>> & fields) {
    std::vector<std::string> data;
    for (const auto& item : fields) {
        auto name = item.first;
        auto value = json_escape(item.second);

        auto result_str = "\"" + json_escape(name) + "\"";
        result_str += ":";
        result_str += "\"" + value + "\"";
        data.push_back(result_str);
    }
    auto result =  join(data, ",");
    return "{" + result + "}";
}

std::string actual_hostname;
std::string get_hostname() {
    if (!actual_hostname.empty()) {
        return actual_hostname;
    }
    char hostname[256];
    if (gethostname(hostname, sizeof(hostname)) == 0) {
        actual_hostname = std::string(hostname);
    }
    return actual_hostname;
}


std::string inject_common_data(const std::string & action, const std::string & data) {
    return "{"
           "\"action\":   \"monitor-" + action + "\""
            ",\"appkey\":"  "\"" + get_app_key() + "\""
            ",\"host\":"  "\"" + get_hostname() + "\""
            ",\"time\":"  "\"" + std::to_string(time(0)) + "\""
            ",\"data\":" + data +
           "}";
}


struct NetworkStats {
    std::string name;
    unsigned long rx_bytes;
    unsigned long tx_bytes;
};


std::vector<NetworkStats> network_start_status;
uint64_t time_network_start;

std::vector<NetworkStats> getNetworkStats() {
#ifdef __APPLE__
    std::vector<NetworkStats> result;
    struct ifaddrs *ifap = nullptr;
    if (getifaddrs(&ifap) == 0) {
        for (struct ifaddrs *ifa = ifap; ifa != nullptr; ifa = ifa->ifa_next) {
            if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_LINK && ifa->ifa_data) {
                struct if_data *ifd = reinterpret_cast<struct if_data *>(ifa->ifa_data);
                result.push_back(NetworkStats{ifa->ifa_name,
                                              static_cast<unsigned long>(ifd->ifi_ibytes),
                                              static_cast<unsigned long>(ifd->ifi_obytes)});
            }
        }
        freeifaddrs(ifap);
    }
    return result;
#else
    std::ifstream net_dev("/proc/net/dev");
    std::vector<NetworkStats> result;
    bool reade_for_process = false;
    std::string line;

    while (std::getline(net_dev, line)) {
        if (! reade_for_process) {
            reade_for_process = line.find("compressed") != std::string::npos;
            continue;
        }
        char name[31];
        unsigned long rx_bytes, tx_bytes;
        std::sscanf(line.c_str(), "%30s %lu %*s %*s %*s %*s %*s %*s %*s %lu", name, &rx_bytes, &tx_bytes);
        result.push_back(NetworkStats{name, rx_bytes, tx_bytes});
    }

    return result;
#endif
}


std::string network_usage() {
    std::vector<std::string>  result;

    if (network_start_status.empty()) {
        network_start_status = getNetworkStats();
        time_network_start = time_current_milliseconds();
        std::this_thread::sleep_for(std::chrono::milliseconds(1000));
    }

    auto network_stop_status = getNetworkStats();
    auto time_network_stop = time_current_milliseconds();
    float duration = (time_network_stop - time_network_start) / 1000.0f;
    if (duration <= 0.0f) {
        duration = 1.0f;
    }

    time_network_start = time_network_stop;

    for (ulong i=0; i<network_start_status.size(); i++) {
        if (i >= network_stop_status.size()) break;
        auto n1 = network_start_status[i];
        auto n2 = network_stop_status[i];
        auto name = n1.name;
        if (!name.empty() && ':' == name.back()) {
            name.pop_back();
        }
        auto rx_diff = n2.rx_bytes >= n1.rx_bytes ? (n2.rx_bytes - n1.rx_bytes) : 0;
        auto tx_diff = n2.tx_bytes >= n1.tx_bytes ? (n2.tx_bytes - n1.tx_bytes) : 0;
        result.push_back(
          "{ \"name\":\""       + name + "\""
        + ", \"read\":"         + std::to_string(rx_diff / duration)
        + ", \"transfer\":"     + std::to_string(tx_diff / duration) + "}");
    }
    network_start_status = network_stop_status;
    return "[" + join(result, ",") + "]";
}

std::string network_usage_report(std::string hostname) {
    auto net = network_usage();
    return inject_common_data("net", net);
}


std::string get_memory_info() {
#ifdef __APPLE__
    std::vector<std::string> result;
    int64_t total_mem = 0;
    size_t len = sizeof(total_mem);
    if (sysctlbyname("hw.memsize", &total_mem, &len, nullptr, 0) == 0) {
        result.push_back("{\"MemTotal\":" + std::to_string(total_mem / 1024) + "}");
    }
    vm_size_t page_size = 0;
    mach_port_t mach_port = mach_host_self();
    mach_msg_type_number_t count = sizeof(vm_statistics64_data_t) / sizeof(integer_t);
    vm_statistics64_data_t vm_stats;
    if (host_page_size(mach_port, &page_size) == KERN_SUCCESS &&
        host_statistics64(mach_port, HOST_VM_INFO64, (host_info64_t)&vm_stats, &count) == KERN_SUCCESS) {
        uint64_t free_mem = (uint64_t)vm_stats.free_count * (uint64_t)page_size / 1024;
        uint64_t active_mem = (uint64_t)vm_stats.active_count * (uint64_t)page_size / 1024;
        uint64_t inactive_mem = (uint64_t)vm_stats.inactive_count * (uint64_t)page_size / 1024;
        uint64_t wired_mem = (uint64_t)vm_stats.wire_count * (uint64_t)page_size / 1024;
        uint64_t compressed_mem = (uint64_t)vm_stats.compressor_page_count * (uint64_t)page_size / 1024;
        uint64_t available_mem = free_mem + inactive_mem;

        result.push_back("{\"MemFree\":" + std::to_string(free_mem) + "}");
        result.push_back("{\"MemAvailable\":" + std::to_string(available_mem) + "}");
        result.push_back("{\"Active\":" + std::to_string(active_mem) + "}");
        result.push_back("{\"Inactive\":" + std::to_string(inactive_mem) + "}");
        result.push_back("{\"Wired\":" + std::to_string(wired_mem) + "}");
        result.push_back("{\"Compressed\":" + std::to_string(compressed_mem) + "}");
    }
    return "[" + join(result, ",") + "]";
#else
    std::ifstream file("/proc/meminfo");
    int count_processed_lines = 20;
    std::vector<std::string> result;

    for (int i = 0; i < count_processed_lines; i++) {
        std::string line;
        std::getline(file, line);
        std::istringstream iss(line);

        std::string name;
        unsigned long long value;
        iss >> name >> value;
        if (':' == name.back()) {
            name.pop_back();
        }
        result.push_back("{\"" + name + "\":" + std::to_string(value) + "}");
    }
    return "[" + join(result, ",") + "]";
#endif
}

std::string memory_report(std::string hostname) {
    auto memory = get_memory_info();
    return inject_common_data("memory", memory);
}

std::string get_uptime() {
#ifdef __APPLE__
    struct timeval boottime;
    size_t len = sizeof(boottime);
    int mib[2] = {CTL_KERN, KERN_BOOTTIME};
    if (sysctl(mib, 2, &boottime, &len, nullptr, 0) == 0) {
        time_t bsec = boottime.tv_sec;
        time_t now = time(nullptr);
        return std::to_string(now - bsec);
    }
    return "0";
#else
    std::ifstream file("/proc/uptime");
    std::string line;
    std::getline(file, line);
    std::istringstream iss(line);

    unsigned long long uptime, idletime;
    iss >> uptime >> idletime;
    return std::to_string(uptime);
#endif
}


struct CPUStats {
    uint64_t user;
    uint64_t nice;
    uint64_t system;
    uint64_t idle;
    uint64_t iowait;
    uint64_t irq;
    uint64_t softirq;
    uint64_t steal;
};


std::vector<CPUStats> read_CPU_stats(int nproc) {
#ifdef __APPLE__
    std::vector<CPUStats> result;

    // Overall CPU stats (index 0)
    mach_msg_type_number_t count = HOST_CPU_LOAD_INFO_COUNT;
    host_cpu_load_info_data_t host_info;
    mach_port_t host_port = mach_host_self();
    if (host_statistics(host_port, HOST_CPU_LOAD_INFO, (host_info_t)&host_info, &count) == KERN_SUCCESS) {
        result.push_back(CPUStats{
            static_cast<uint64_t>(host_info.cpu_ticks[CPU_STATE_USER]),
            static_cast<uint64_t>(host_info.cpu_ticks[CPU_STATE_NICE]),
            static_cast<uint64_t>(host_info.cpu_ticks[CPU_STATE_SYSTEM]),
            static_cast<uint64_t>(host_info.cpu_ticks[CPU_STATE_IDLE]),
            0, 0, 0, 0
        });
    } else {
        result.push_back(CPUStats{0, 0, 0, 0, 0, 0, 0, 0});
    }

    // Per-core CPU stats (indices 1..nproc)
    natural_t num_cpus = 0;
    processor_info_array_t cpu_info = nullptr;
    mach_msg_type_number_t num_cpu_info = 0;
    if (host_processor_info(host_port, PROCESSOR_CPU_LOAD_INFO, &num_cpus, &cpu_info, &num_cpu_info) == KERN_SUCCESS) {
        for (natural_t i = 0; i < num_cpus; ++i) {
            uint64_t u = cpu_info[CPU_STATE_MAX * i + CPU_STATE_USER];
            uint64_t n = cpu_info[CPU_STATE_MAX * i + CPU_STATE_NICE];
            uint64_t s = cpu_info[CPU_STATE_MAX * i + CPU_STATE_SYSTEM];
            uint64_t id = cpu_info[CPU_STATE_MAX * i + CPU_STATE_IDLE];
            result.push_back(CPUStats{u, n, s, id, 0, 0, 0, 0});
        }
        vm_deallocate(mach_task_self(), (vm_address_t)cpu_info, num_cpu_info * sizeof(integer_t));
    }

    while (result.size() < static_cast<size_t>(nproc + 1)) {
        result.push_back(CPUStats{0, 0, 0, 0, 0, 0, 0, 0});
    }
    return result;
#else
    std::ifstream file("/proc/stat");
    std::vector<CPUStats> result;

    for (int i=0; i< nproc +1; i++) {   // first line which contains overall CPU stats
        std::string line;
        std::getline(file, line);
        std::istringstream iss(line);
        std::string cpu;
        unsigned long long user, nice, system, idle, iowait, irq, softirq, steal;
        iss >> cpu >> user >> nice >> system >> idle >> iowait >> irq >> softirq >> steal;
        result.push_back(CPUStats{user, nice, system, idle, iowait, irq, softirq, steal});
    }
    return result;
#endif
}

float calculate_CPU_usage(const CPUStats& start, const CPUStats& end) {
    auto prevIdle = start.idle + start.iowait;
    auto idle = end.idle + end.iowait;
    auto prevNonIdle = start.user + start.nice + start.system + start.irq + start.softirq + start.steal;
    auto nonIdle = end.user + end.nice + end.system + end.irq + end.softirq + end.steal;

    auto prevTotal = prevIdle + prevNonIdle;
    auto total = idle + nonIdle;

    auto totald = total - prevTotal;
    auto idled = idle - prevIdle;

    float cpu_percentage = totald > 0 ? ((totald - idled) / (float)totald) * 100 : 0;
    return cpu_percentage;
}

static int nproc = 0;
std::vector<CPUStats> cpu_start_status;

int get_nproc_count() {
    long count = sysconf(_SC_NPROCESSORS_ONLN);
    if (count <= 0) {
        count = std::thread::hardware_concurrency();
    }
    return count > 0 ? static_cast<int>(count) : 1;
}

std::string cpu_usage() {
    std::vector<std::string> result;

    if (nproc <= 0) {
        nproc = get_nproc_count();
        std::cout << "nproc:::" << nproc << "\n";
    }
    nproc = nproc > 0 ? nproc : 1;
    if (cpu_start_status.empty()) {
        cpu_start_status = read_CPU_stats(nproc);
        std::this_thread::sleep_for(std::chrono::milliseconds(1000));
    }

    std::vector<CPUStats> cpu_stop_status = read_CPU_stats(nproc);

    for (int i=0; i<nproc+1; i++) {
        if (i < cpu_start_status.size() && i < cpu_stop_status.size()) {
            result.push_back(std::to_string(calculate_CPU_usage(cpu_start_status[i], cpu_stop_status[i])));
        }
    }
    cpu_start_status = cpu_stop_status;

    return "[" + join(result, ",") + "]";
}

std::string get_loadavg() {
    double ld[3];
    getloadavg(ld, 3);
    return "[" + std::to_string(ld[0]) + "," + std::to_string(ld[1]) + "," + std::to_string(ld[2]) + "]";
}

std::string cpu_usage_report(std::string & hostname) {
    auto cpu_data = cpu_usage();
    auto loadavg = get_loadavg();
    auto uptime = get_uptime();

    auto data = "{"
                        "\"cpu\":" + cpu_data + ""
                        ",\"uptime\":"    + uptime + ""
                        ",\"loadavg\":"   + loadavg
                     + "}";

    return inject_common_data("cpu", data);
}


std::string disk_space(std::string & mount_point_str) {
    std::vector<std::string> result;

    std::vector<std::string> mount_points = split_trim(mount_point_str.empty() ? "/" : mount_point_str, ";");

    for (auto path : mount_points) {
        struct statvfs buf;
        if (statvfs(path.c_str(), &buf) == 0) {
            auto total = buf.f_blocks * buf.f_frsize;
            auto free = buf.f_bfree * buf.f_frsize;
            auto used = total - free;
            auto usage = total > 0 ? used * 100 / total : 0;   // /proc and alike have no blocks

            result.push_back("{"
                               "\"mounted\":" "\"" + path + "\""
                             + ",\"total\":" + std::to_string(total)
                             + ",\"free\":" + std::to_string(free)
                             + ",\"usage\":" + std::to_string(usage)
                             + "}");
        }
    }
    return inject_common_data("disk", "[" + join(result, ",") + "]");
}


std::vector<std::pair<std::string, std::string>>
parse_command_line_ps(const std::string & input, int marker, const std::vector<std::string> & names) {
    std::istringstream iss(input);
    std::string part;
    std::vector<std::string> parts;
    std::vector<std::string> command_line_parts;
    std::vector<std::pair<std::string, std::string>> param_values;

    for (int i=0; i<100; i++) {
        if (iss >> part) {
            if (i < marker) {
                auto value = part;
                param_values.push_back(std::pair<std::string, std::string>(names[i], part));

            } else {
                command_line_parts.push_back(part);
            }
        }
    }
    if (!command_line_parts.empty()) {
        auto cmd = truncate_utf8(join(command_line_parts, " "), MAX_COMMAND_BYTES);
        param_values.push_back(std::pair<std::string, std::string>(names[marker], cmd));
    }

    return param_values;
}

std::vector<std::pair<std::string, int>>
command_line_blanks_posit(const std::string & input,
                          const std::vector<std::string> & names) {
    std::vector<std::pair<std::string, int>> result;

    for (auto name : names) {
        int idx = input.find(name);
        result.push_back(std::pair<std::string, int>(name, idx));
    }
    return result;
}

std::vector<std::pair<std::string, std::string>>
command_line_blanks_posit_parse(const std::string & input, std::vector<std::pair<std::string, int>> & names) {
    std::vector<std::pair<std::string, std::string>> result;

    std::string param_name = "";
    int start = -1;

    for (auto item : names) {
        auto name = item.first;
        int idx = item.second;
        if (start != -1) {
            auto value = trim(input.substr (start, idx - start));
            result.push_back(std::pair<std::string, std::string>(param_name, value));
            param_name = name;
            start = idx;
            continue;
        }
        start = idx;
        param_name = name;
    }
    result.push_back(std::pair<std::string, std::string>(param_name, input.substr (start, input.size())));
    return result;
}

std::vector<std::string> file_as_lines(std::string & filename) {
    std::vector<std::string> result;

    std::ifstream file(filename);
    if (!file.is_open()) {
        return result;
    }
    std::string line;
    while (std::getline(file, line)) {
        result.push_back(line);
    }

    file.close();
    return result;
}

void kill_process(int current_pid) {
    auto command = "kill -9 " + std::to_string(current_pid);
    auto ps_info = exec_command(command.c_str());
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
        bool idle = write_queue_.empty();
        write_queue_.push_back(msg + "\n");
        if (idle) do_write();
    }

private:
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
                    write_queue_.pop_front();
                    if (!write_queue_.empty()) do_write();
                } else {
                    socket_.close();
                }
            });
    }

    boost::asio::ip::tcp::socket socket_;
    std::deque<std::string>      write_queue_;
    std::array<char, 64>         read_buf_;
};

// [AI-NEW] TCP server: owns its own io_context and thread so it does not
// interfere with the main io_context that Agent/UDP runs on.
// Call broadcast() from any thread — it posts to the server's io_context.
class TcpServer {
public:
    explicit TcpServer(unsigned short port)
        : acceptor_(ioc_, {boost::asio::ip::tcp::v4(), port}) {
        do_accept();
        thread_ = std::thread([this]{ run(); });
        std::cout << "TCP Server listening on port " << port << "\n";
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


class Agent {
private:
    boost::asio::ip::udp::endpoint endpoint_;
    boost::asio::ip::udp::socket socket_;
    boost::asio::system_timer timer_;
    unsigned timeout_;
    bool print_sent_message_;
    std::string params_;
    std::string slack_app_url_;
    TcpServer* tcp_server_;  // [AI-NEW] optional TCP server; nullptr = TCP disabled

    std::string message_;
    boost::unordered_map<std::string, uint64_t> times_;
    boost::unordered_map<std::string, uint64_t> timeouts_;
    boost::unordered_map<std::string, std::string> extra_params_;

#ifdef USESSL
    SlackStatusSender *  slackPost = nullptr;
#endif
    std::unordered_map<std::string, std::time_t> message_sent_map_;

public:
    Agent(boost::asio::io_context& ioc,
                           unsigned timeout_sec,
                           const boost::asio::ip::address& multicast_address,
                           short unsigned port,
                           const std::string & params,
                           const std::string & slack_app_url,
                           bool print_sent_message,
                           TcpServer* tcp_server = nullptr)  // [AI-NEW]
            : endpoint_{multicast_address, port}
            , socket_{ioc, endpoint_.protocol()}
            , timer_(ioc)
            , timeout_{timeout_sec}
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
        if (params.find("--actions=") != std::string::npos) {
            params_ = params.substr(strlen("--actions="), 1000);
        }
        std::cout << "Version: " << VERSION << "\n";
        std::cout << "Statistics endpoint: " << multicast_address << ":" << port << "\n";
        std::cout << "Requested statistics:\n";

        for (auto & name_str: split_trim(params_, ",")) {
            auto param_val = split_trim(name_str, ":");
            std::string name;
            auto param_printed = false;
            if (param_val.size() == 2) {
                name = param_val[0];
                uint64_t value = param_val.size() > 1 ? atoi(param_val[1].c_str()) : timeout_;
                timeouts_[name] = value;
                times_[name] = 0;
                auto separator = name.size() > strlen("disk") ? "\t" : "\t\t";
                std::cout << "  " << name << ":" << separator << value << " seconds";
                param_printed = true;
            }
            if (name_str.find("[") != std::string::npos && name_str.find("]") != std::string::npos) {
                auto pozit = name_str.find("[");
                auto extra_params = name_str.substr(pozit + 1, name_str.size() - pozit -2);
                if (name.empty()) {
                    name = name_str.substr(0, pozit);
                }
                extra_params_[name] = extra_params;
                if (! param_printed) {
                    auto separator = name.size() > strlen("disk") ? "\t" : "\t\t";
                    auto comment = name == "dailyreport" ? "\t\t" : " seconds (default)";
                    std::cout << "  " << name << ":" << separator << timeout_ << comment;
                }
                std::cout << "\t[" << extra_params << "]";
            }
            std::cout << "\n";
        }

        send_message_and_next(compose_message("start"));
    }

    bool need_debounce_message(std::string & message, int interval) {
        if (message_sent_map_.find(message) != message_sent_map_.end()) {
            time_t now =  std::time(nullptr);
            time_t lastSent = message_sent_map_[message];
            auto real_interval = interval == -1 ? DEBOUNCE_TIME_SEC : interval;
            if (now - lastSent < real_interval) {
                return true;
            }
        }
        return false;
    }

    void register_message(std:: string & message) {
        message_sent_map_[message] = std::time(nullptr);
    }

#ifdef USESSL
    void send_message(SlackStatusSender * sender, std::string & message) {
        send_message(sender, message, -1);
    }

    void send_message(SlackStatusSender * sender, std::string & message, int interval) {
        if (!need_debounce_message(message, interval)) {
            sender->send(message);
            register_message(message);
        }
    }

    SlackStatusSender * getSlackInfraChannel() {
        if (slackPost == nullptr) {
            slackPost = new SlackStatusSender("hooks.slack.com", slack_app_url_);
        }
        return slackPost;
    }
#endif
    std::vector<std::string>
    process_lines(const std::vector<std::string> & lines, const std::vector<std::string> & names) {
        std::vector<std::string> result;
        auto idxs = command_line_blanks_posit(lines.at(0), names);
        for (ulong n = 1; n < lines.size(); n++) {
            auto & line = lines.at(n);
            if (!line.empty()) {
                auto data = command_line_blanks_posit_parse(line, idxs);
                result.emplace_back(as_json_string(data));
            }
        }
        return result;
    }

    std::vector<std::string>
    process_lines_by_blank(const std::vector<std::string> & lines, const std::vector<std::string> & names) {
        std::vector<std::string> result;

        for (const auto & line : lines) {
            if (!line.empty()) {
                auto values = split_trim(line, " ");
                std::vector<std::pair<std::string, std::string>> data;
                if (values.size() > names.size()) {
                    data.emplace_back(std::pair<std::string, std::string>("ERROR", line));
                    continue;
                }
                for (auto i = 0; i < values.size(); i++) {
                    auto value = values[i];
                    auto name = i < names.size() ? names[i] : "";
                    data.emplace_back(std::pair<std::string, std::string>(name, value));
                }
                result.push_back(as_json_string(data));
            }
        }
        return result;
    }

    std::string unpack_iftop_line( std::vector<std::string> & params,
                                   std::vector<std::string> & names,
                                   std::string direction) {
        std::vector<std::string> tmp;
        for (auto i=0; i< params.size(); i++) {

            if(i >= names.size()) {
                break;
            }
            auto & value = params[i];
            auto & name = names[i];
            if (name == "-") {
                continue;
            }
            if (name == "TXRX") {
                value = direction;
            }

            tmp.push_back("{\"" + name + "\":\"" + value + "\"}");
        }
        return join(tmp, ",");
    }

    std::string iftop_usage() {
        std::string filename = "iftop-result.txt";

        std::vector<std::string> result;
        std::vector<std::string> tx_names{"-", "-", "IP", "TXRX", "2sec", "10sec", "40sec", "cumulative"};
        std::vector<std::string> rx_names{"-", "IP", "TXRX", "2sec", "10sec", "40sec", "cumulative"};
        std::vector<std::string> total_names{"2sec", "10sec", "40sec"};

        auto started = 0;
        bool first_parsed_line = true;

        for (auto line: file_as_lines(filename)) {
            if(line.size() > 2  && line[0] == '=') {
                break;
            }
            if(line.size() > 2  && line[0] == '-') {
                started += 1;
                continue;
            }
            if (started == 0) {
                continue;
            }
            std::vector<std::string> params = split(line, " ");
            std::string item;
            if (started == 1) {
                auto item_regular = first_parsed_line
                        ? unpack_iftop_line(params, tx_names, std::string("TX"))
                        : unpack_iftop_line(params, rx_names, std::string("RX"));
                first_parsed_line = !first_parsed_line;
                item = "[" + item_regular + "]";
            }
            if (started >= 2) {
                std::vector<std::string> base_params = split(line, ":");
                if (base_params.size() > 1) {
                    params = split(base_params[1], " ");
                    auto item_total = unpack_iftop_line(params, total_names, std::string(""));
                    item = "{\"" + trim(base_params[0]) + "\":[" + item_total + "]}";
                }
            }
            result.push_back(item);
        }
        return inject_common_data("iftop", "[" + join(result, ",") + "]");
    }

    std::string compose_message(std::string message_type) {
        auto hostname = get_hostname();
        std::string action = message_type;
        const char * command = nullptr;

        times_[message_type] = time_current_seconds();

        if (message_type == "start") {
            return cpu_usage_report(hostname);
        }
        if (message_type == "cpu" ) {
            return cpu_usage_report(hostname);
        }
        if (message_type == "iftop") {
            return iftop_usage();
        }
        if (message_type == "net" ) {
            return network_usage_report(hostname);
        }
        if (message_type == "memory" ) {
            return memory_report(hostname);
        }
        if (message_type == "disk") {
            return disk_space(extra_params_[message_type]);
        }
        if (message_type == "hostinfo") {
#ifdef __APPLE__
            auto sw_info = exec_command("sw_vers");
            auto uname_info = exec_command("uname -a");
            std::vector<std::pair<std::string, std::string>> data;
            data.emplace_back(std::pair<std::string, std::string>("Operating System", "macOS"));
            for (const auto & line : split(sw_info, "\n")) {
                if (!line.empty()) {
                    auto params = split(line, ":");
                    if (params.size() >= 2) {
                        auto name = trim(params[0]);
                        auto value = trim(params[1]);
                        data.emplace_back(std::pair<std::string, std::string>(name, value));
                    }
                }
            }
            if (!uname_info.empty()) {
                data.emplace_back(std::pair<std::string, std::string>("Kernel", trim(uname_info)));
            }
            auto result = as_json_string(data);
            return inject_common_data(action, result);
#else
            auto host_info = exec_command("hostnamectl");
            std::vector<std::pair<std::string, std::string>> data;
            if (!host_info.empty()) {
                for (const auto & line : split(host_info, "\n")) {
                    if (!line.empty()) {
                        auto params = split(line, ":");
                        if (params.size() >= 2) {
                            auto name = trim(params[0]);
                            auto value = trim(params[1]);
                            data.emplace_back(std::pair<std::string, std::string>(name, value));
                        }
                    }
                }
                auto result = as_json_string(data);
                return inject_common_data(action, result);
            }
#endif
        }
        if (message_type == "tcp") {
#ifdef __APPLE__
            auto posts_info = exec_command("netstat -anp tcp");
            if (!posts_info.empty()) {
                std::vector<std::string> res;
                const auto lines = split(posts_info, "\n");
                std::vector<std::string> result;
                for (size_t idx = 2; idx < lines.size(); idx++) {
                    const auto & line = lines[idx];
                    if (line.empty()) continue;
                    auto values = split_trim(line, " ");
                    if (values.size() >= 6) {
                        std::vector<std::pair<std::string, std::string>> entry;
                        entry.emplace_back("Proto", values[0]);
                        entry.emplace_back("Recv-Q", values[1]);
                        entry.emplace_back("Send-Q", values[2]);
                        entry.emplace_back("Local Address", values[3]);
                        entry.emplace_back("Foreign Address", values[4]);
                        entry.emplace_back("State", values[5]);
                        result.push_back(as_json_string(entry));
                    }
                }
                return inject_common_data(action, rows_as_json_array(result, action));
            }
#else
            auto posts_info = exec_command("ss  -tlnp"); // TCP ... UDP - -tulnp
            if (!posts_info.empty()) {
                std::vector<std::string> res;
                boost::replace_all(posts_info, " Address", ":Address");
                const auto names = split("State,Recv-Q,Send-Q,Local:Address:Port,Peer:Address:Port,Process,Unknown1,Unknown2m,Unknown3", ",");
                const auto lines = split(posts_info, "\n");

                auto result = process_lines_by_blank(lines, names);
                return inject_common_data(action, rows_as_json_array(result, action));
            }
#endif
        }
        if (message_type == "docker") {
            auto docker_info = exec_command("docker ps --no-trunc -a");
            if (!docker_info.empty()) {
                std::vector<std::string> res;
                boost::replace_all(docker_info, "CONTAINER ID", "CONTAINER_ID");
                const auto names = split("CONTAINER_ID,IMAGE,COMMAND,CREATED,STATUS,PORTS,NAMES", ",");
                const auto lines = split(docker_info, "\n");

                auto result = process_lines(lines, names);
                return inject_common_data(action, "[" + join(result, ",") + "]");
            }
        }
        if (message_type == "iostat") {
            // TBD
        }
        if (message_type == "ioping") {
            // TBD - used together with 'df'
        }
        if (message_type == "date") {
            std::vector<std::string> result;
            std::vector<std::pair<std::string, std::string>> date_status;

            std::string mount_point_str = extra_params_[message_type];
            std::vector<std::string> hosts = split_trim(mount_point_str, ";");
#ifdef __APPLE__
            auto const cmd = "date +'%Y-%m-%d %H:%M:%S %Z %z'";
#else
            auto const cmd = "date +'%Y-%m-%d %H:%M:%S.%4N %Z %:z'";
#endif
            auto resp = exec_command(cmd);
            resp.pop_back();   // remove \n
            return inject_common_data(action, "\"" + resp + "\"");
        }
        if (message_type == "host") {
            std::vector<std::string> result;
            std::vector<std::pair<std::string, std::string>> host_status;

            std::string mount_point_str = extra_params_[message_type];
            std::vector<std::string> hosts = split_trim(mount_point_str, ";");
            for (auto const & host : hosts) {
                auto const cmd = "netcat -zvw1 " + host + " 22 2>&1";
                auto host_resp = exec_command(cmd.c_str());
                std::string status = "OK";
#ifdef USESSL
                if (host_resp.find("succeeded") == std::string::npos) {
                    auto message = ":fire: :fire: :fire: *ERROR* HOST " + host + " *DOWN*";
                    send_message(getSlackInfraChannel(), message);
                    status = "ERROR";
                }
#endif
                host_status.push_back(std::pair<std::string, std::string>(host, status));
            }
            result.push_back(as_json_string(host_status));
            auto rs = result.empty() ? "" : join(result, ",");
            return inject_common_data(action, "[" + rs + "]");
        }
        if (message_type == "python") {
            command = "ps -eo pcpu,pmem,pid,ppid,user,etime,command | grep python";
            action = "python";
            message_type = "_ps";
        }
        if (message_type == "xtest") {
            command = "ps -eo pcpu,pmem,pid,ppid,user,etime,command | grep XTEST";
            action = "xtest";
            message_type = "_ps";
        }
        if (message_type == "ps") {
            command = "ps -eo pcpu,pmem,pid,ppid,user,etime,command";
            action = "ps";
            message_type = "_ps";
        }
        if (message_type == "_ps") {
            auto ps_info = exec_command(command);
            const auto names = split("PCPU,PMEM,PID,PPID,USER,ELAPSED,COMMAND", ",");
            const auto lines = split(ps_info, "\n");

            auto current_pid = -1;
            std::vector<std::pair<double, std::string>> rows;   // weight, json
            for (ulong n = 0; n < lines.size(); n++) {
                auto & line = lines.at(n);
                if (!line.empty()) {
                    auto data = parse_command_line_ps(line, 6, names);
                    double weight = 0;
                    for (const auto & p : data) {
                        if (p.first == "PCPU" || p.first == "PMEM") {
                            weight = std::max(weight, atof(p.second.c_str()));
                        }
                    }
                    if (action == "ps" && n == 0) {
                        weight = 1e9;   // the header line stays first
                    }
                    rows.emplace_back(weight, as_json_string(data));
                    if (action == "kill_cpu" || action == "kill_mem") {
                        for (auto &p: data) {
                            if (p.first == "PID") {
                                current_pid = atoi(p.second.c_str());
                                break;
                            }
                        }
                    }
                    if (action == "kill_cpu") {
                        auto max_cpu_bound = atoi(extra_params_["kill_cpu"].c_str());
                        if (max_cpu_bound > 1) { // minimal value just for avoiding error stopped
                            for (auto &p: data) {
                                if (p.first == "PCPU") {
                                    auto cpu_usage = atoi(p.second.c_str());
                                    if (cpu_usage > max_cpu_bound) {
                                        kill_process(current_pid);
                                        auto message =
                                                ":fire: *Attention* Python Process [" + std::to_string(current_pid)
                                                + "] was kill because CPU " + std::to_string(cpu_usage)
                                                + "% exceed the limit " + std::to_string(max_cpu_bound) +
                                                "%; Process info: " + line;
#ifdef USESSL
                                        send_message(getSlackInfraChannel(), message);
#endif
                                    }
                                }
                            }
                        }
                    }
                    if (action == "kill_mem") {
                        auto max_mem_bound = atoi(extra_params_["kill_mem"].c_str());
                        if (max_mem_bound > 1) {
                            for (auto &p: data) {
                                if (p.first == "PMEM") {
                                    auto mem_usage = atoi(p.second.c_str());
                                    if (mem_usage > max_mem_bound) {
                                        kill_process(current_pid);
                                        auto message =
                                                ":fire: *Attention* Python Process [" + std::to_string(current_pid)
                                                + "] was kill because MEMORY usage " + std::to_string(mem_usage)
                                                + "% exceed the limit " + std::to_string(max_mem_bound) +
                                                "%; Process info: " + line;
#ifdef USESSL
                                        send_message(getSlackInfraChannel(), message);
#endif

                                    }
                                }
                            }
                        }
                    }

                }
            }

            // The heaviest processes go first: they must survive if the packet overflows.
            std::stable_sort(rows.begin(), rows.end(),
                             [](const auto & a, const auto & b) { return a.first > b.first; });
            std::vector<std::string> result;
            result.reserve(rows.size());
            for (auto & row : rows) {
                result.push_back(std::move(row.second));
            }
            return inject_common_data(action, rows_as_json_array(result, action));
        }
        if (message_type == "df") {
            auto df_info = exec_command("df -l");
            const auto lines = split(df_info, "\n");
            auto header_line = lines.at(0);
            boost::replace_all(header_line, "Mounted on", "Mounted_on");
            auto names = split_trim(header_line, " ");
            std::string mount_point_str = extra_params_[message_type];
            std::vector<std::string> mount_points;   // empty means every disk
            if (!mount_point_str.empty()) {
                mount_points = split_trim(mount_point_str, ";");
            }

            std::vector<std::string> result;
            for (ulong i=1; i<lines.size(); i++) {
                if (lines.at(i).empty()) {
                    break;
                }

                std::vector<std::pair<std::string, std::string>> data;
                auto values = split_trim(lines.at(i), " ");
                if (values.size() < names.size()) {
                    continue;
                }
                // The mount point is the last column (6th on Linux, 9th on macOS) and may contain blanks.
                const auto last = names.size() - 1;
                values[last] = join(std::vector<std::string>(values.begin() + last, values.end()), " ");
                if (!mount_points.empty()) {
                    auto & mount_point = values[last];
                    if (count(mount_points.begin(), mount_points.end(), mount_point) <= 0) {
                        continue;   // skip this disk
                    }
                }
                for (ulong j=0; j<names.size(); j++) {
                    data.push_back(std::pair<std::string, std::string>(names[j], values[j]));
                }
                result.push_back(as_json_string(data));
            }
            return inject_common_data(action, "[" + join(result, ",") + "]");
        }
        return "INVALID MODE: " + message_type;
    }

    void send_message(std::string message) {
        if (print_sent_message_) {
            std::cout << message << "\n\n";
        }
        send_udp(message);
        if (tcp_server_) tcp_server_->broadcast(message);  // [AI-NEW]
    }

    void send_message_and_next(std::string message) {
        std::cout << "start sending data....\n";
        if (print_sent_message_) {
            std::cout << message << "\n\n";
        }
        send_udp(message);
        if (tcp_server_) tcp_server_->broadcast(message);  // [AI-NEW]
        // Scheduled even if the first packet failed: the network may come up later.
        timer_.expires_after(std::chrono::seconds{timeout_});
        timer_.async_wait([this](const boost::system::error_code &ec) { handle_timeout(ec); });
    }

    // Synchronous on purpose: handle_timeout() never returns to the io_context, so the
    // completion of an async send would never run and its error would never be seen.
    void send_udp(const std::string & message) {
        boost::system::error_code ec;
        socket_.send_to(boost::asio::buffer(message), endpoint_, 0, ec);
        if (ec) {
            std::cerr << "UDP send error (" << message.size() << " bytes): " << ec.message() << "\n";
        }
    }

    bool need_start(std::string action, uint64_t current_time) {
        if (timeouts_.find(action) != timeouts_.end()) {
            auto last_started = times_[action];
            auto timeout = timeouts_[action];
            return last_started == 0 || last_started + timeout  < current_time;
        }
        return false;
    }

    void check_send_daily_report() {
        std::string message = "dailyreport";
        if (extra_params_.find(message) != extra_params_.end()) {
            std::string dailyreport_str = extra_params_[message];
            std::vector<std::string> timeparts = split_trim(dailyreport_str, "-");
            int hour =  8;
            int min =  0;
            if (timeparts.size() == 2) {
                try {
                    hour = atoi(timeparts[0].c_str());
                    min  = atoi(timeparts[1].c_str());
                }
                catch (const std::exception &e) {
                }

                std::time_t current_time = std::time(nullptr);
                std::tm *utc_time = std::gmtime(&current_time);

                if (utc_time->tm_hour == hour && utc_time->tm_min >= min) {
                    auto hostname = get_hostname();
#ifdef USESSL
                    auto msg = std::string(":large_green_circle: *HOST AGENT OK* Host: [" + hostname + "]");
                    send_message(getSlackInfraChannel(), msg, 60 * 60 * 24);
#endif
                }
            }
        }
    }

    void handle_timeout(const boost::system::error_code& ec) {
        int cnt = 0;
        while (true) {
            uint64_t current_time = time_current_seconds();
            if (need_start("disk", current_time))       send_message(compose_message("disk"));
            if (need_start("docker", current_time))     send_message(compose_message("docker"));
            if (need_start("ps", current_time))         send_message(compose_message("ps"));
            if (need_start("df", current_time))         send_message(compose_message("df"));
            if (need_start("tcp", current_time))        send_message(compose_message("tcp"));
            if (need_start("net", current_time))        send_message(compose_message("net"));
            if (need_start("memory", current_time))     send_message(compose_message("memory"));
            if (need_start("hostinfo", current_time))   send_message(compose_message("hostinfo"));
            if (need_start("iftop", current_time))      send_message(compose_message("iftop"));
            if (need_start("host", current_time))       send_message(compose_message("host"));
            if (need_start("date", current_time))       send_message(compose_message("date"));
            if (need_start("python", current_time))     send_message(compose_message("python"));
            if (need_start("xtext", current_time))      send_message(compose_message("xtext"));
            if (need_start("cpu", current_time))        send_message(compose_message("cpu"));

            std::this_thread::sleep_for(std::chrono::milliseconds(1 * 500));
            if (++cnt > 10000000) {
                cnt = 0;
            }
            if (cnt % 120 == 0) {
                check_send_daily_report();
            }
        }
    }
};

void usage_massage(const char * pname, const char * example) {
    std::cerr << "VERSION: [" << VERSION  << "]\n";
    std::cerr << "USAGE:" << pname << " <multicast group / UDP IP > <port> <default_timeout_sec> [--apikey= API_KEY] [--actions=\"cpu:N,disk:N[<mount1;mount2;..>],df:N[<mount1;..>],ps:N,python:N,iftop:N,hostinfo:N,docker:N\", ...] [--tcpport=<port>] [-d | -p]\n";  // [AI-NEW] --tcpport
    std::cerr << "FULL EXAMPLE: " << pname << " 127.0.0.1 6666 60 --actions=" << example << " --tcpport=7777\n";  // [AI-NEW]
}

int main(int argc, char* argv[]) {
    auto params = "\"cpu:5,disk:120[/],df:120[/;/data],dailyreport[7-00],ps:30,net:20,memory:30,python:30,tcp:30,hostinfo,docker:120\"";
    auto apikey = "";
    auto securekey = "";
    auto slack_path = "";
    auto sysroot = "/";
    try {
        if (argc < 4) {
            usage_massage(argv[0], params);
            return EXIT_FAILURE;
        }
        auto address = argv[1];
        auto port = argv[2];
        auto timeout_sec = argv[3];
        bool need_daemonize = false;
        bool self_print = false;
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

        // Checked before daemonize(), which closes stderr.
        for (const auto * action : {"kill_cpu", "kill_mem"}) {
            if (std::string(params).find(action) != std::string::npos) {
                std::cerr << "ERROR: '" << action << "' is disabled: it is not implemented safely yet, "
                          << "no process will be killed. Other actions continue.\n";
            }
        }

        if (need_daemonize) {
            std::cout << "Run as daemon...\n";
            daemonize();
        }

        boost::asio::io_context ioc;

        auto timer = boost::asio::steady_timer(ioc);
        tick(timer, 10);

        // [AI-NEW] Optionally start TCP server (runs in its own thread/io_context).
        std::unique_ptr<TcpServer> tcp_server;
        if (tcp_port > 0) {
            tcp_server = std::make_unique<TcpServer>((unsigned short)tcp_port);
        }

        Agent agent(ioc,
                     atoi(timeout_sec),
                     boost::asio::ip::make_address(address),
                     (short unsigned)atoi(port),
                     params,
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
