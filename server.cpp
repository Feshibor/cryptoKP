#include "httplib.h"
#include <fstream>
#include <map>
#include <mutex>
#include <random>
#include <filesystem>
#include <sstream>

namespace fs = std::filesystem;

std::map<std::string, std::string> users;
std::map<std::string, std::string> tokens;
std::map<std::string, std::vector<std::string>> files;
std::mutex mtx;
const std::string STORAGE = "/tmp/serpent_rc6_storage";

std::string hash_pass(const std::string& p) {
    return std::to_string(std::hash<std::string>{}(p));
}

std::string gen_token() {
    static std::mt19937 gen(std::random_device{}());
    static const char* h = "0123456789abcdef";
    std::string t;
    for (int i = 0; i < 32; i++) t += h[gen() % 16];
    return t;
}

std::pair<std::string,std::string> parse_creds(const std::string& body) {
    auto pos = body.find(':');
    if (pos == std::string::npos) return {"", ""};
    return { body.substr(0, pos), body.substr(pos + 1) };
}

int main() {
    fs::create_directories(STORAGE);
    httplib::Server svr;

    svr.Post("/register", [](const auto& req, auto& res) {
        auto [login, pass] = parse_creds(req.body);
        std::lock_guard<std::mutex> l(mtx);
        if (users.count(login)) { 
            res.status = 400; 
            res.set_content("exists", "text/plain"); 
            return; }
        users[login] = hash_pass(pass);
        res.set_content("ok", "text/plain");
    });

    svr.Post("/login", [](const auto& req, auto& res) {
        auto [login, pass] = parse_creds(req.body);
        std::lock_guard<std::mutex> l(mtx);
        auto it = users.find(login);
        if (it == users.end() || it->second != hash_pass(pass)) {
            res.status = 401; 
            res.set_content("bad", "text/plain"); 
            return;
        }
        std::string tok = gen_token();
        tokens[tok] = login;
        files[tok];
        res.set_content(tok, "text/plain");
    });

    svr.Get("/files", [](const auto& req, auto& res) {
        auto auth = req.get_header_value("Authorization");
        if (auth.rfind("Bearer ", 0) != 0) { 
            res.status = 401; 
            return; }
        std::string tok = auth.substr(7);
        std::lock_guard<std::mutex> l(mtx);
        if (!tokens.count(tok)) { res.status = 401; return; }
        std::ostringstream os;
        for (auto& p : files[tok]) os << p << "|" << (long long)fs::file_size(p) << "\n";
        res.set_content(os.str(), "text/plain");
    });

    svr.Post("/files", [](const auto& req, auto& res) {
        auto auth = req.get_header_value("Authorization");
        if (auth.rfind("Bearer ", 0) != 0) { res.status = 401; return; }
        std::string tok = auth.substr(7);
        std::string name = req.has_param("filename") ? req.get_param_value("filename") : "file.bin";
        std::string path = STORAGE + "/" + gen_token() + "_" + name;
        std::ofstream(path, std::ios::binary).write(req.body.data(), req.body.size());
        std::lock_guard<std::mutex> l(mtx);
        if (!tokens.count(tok)) { 
            res.status = 401; 
            return; }
        files[tok].push_back(path);
        res.set_content("ok", "text/plain");
    });

    svr.Get(R"(/files/(\d+))", [](const auto& req, auto& res) {
        auto auth = req.get_header_value("Authorization");
        if (auth.rfind("Bearer ", 0) != 0) { res.status = 401; return; }
        std::string tok = auth.substr(7);
        size_t idx = std::stoul(req.matches[1]);
        std::lock_guard<std::mutex> l(mtx);
        if (!tokens.count(tok) || idx >= files[tok].size()) { 
            res.status = 404; 
            return; }
        std::ifstream in(files[tok][idx], std::ios::binary);
        std::string data((std::istreambuf_iterator<char>(in)), {});
        res.set_content(data, "application/octet-stream");
    });

    svr.Delete(R"(/files/(\d+))", [](const auto& req, auto& res) {
        auto auth = req.get_header_value("Authorization");
        if (auth.rfind("Bearer ", 0) != 0) { res.status = 401; return; }
        std::string tok = auth.substr(7);
        size_t idx = std::stoul(req.matches[1]);
        std::lock_guard<std::mutex> l(mtx);
        if (!tokens.count(tok) || idx >= files[tok].size()) { 
            res.status = 404; 
            return; }
        fs::remove(files[tok][idx]);
        files[tok].erase(files[tok].begin() + idx);
        res.set_content("ok", "text/plain");
    });

    svr.listen("0.0.0.0", 8081);
}