#include "httplib.h"
#include "rc6.hpp"
#include "serpent.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <sstream>
#include <filesystem>
#include <cctype>

std::vector<uint8_t> read_file(const std::string& p) {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), {}};
}

void write_file(const std::string& p, const std::vector<uint8_t>& d) {
    std::ofstream(p, std::ios::binary).write((const char*)d.data(), d.size());
}

std::vector<uint8_t> pad(const std::vector<uint8_t>& d) {
    size_t n = 16 - (d.size() % 16);
    auto r = d; r.insert(r.end(), n, (uint8_t)n); return r;
}

std::vector<uint8_t> unpad(const std::vector<uint8_t>& d) {
    if (d.empty()) return d;
    size_t n = d.back();
    if (n > 16 || n > d.size()) return d;
    return {d.begin(), d.end() - n};
}

std::string ask_algorithm() {
    std::string alg;
    while (true) {
        std::cout << "Алгоритм (RC6/Serpent): ";
        std::cin >> alg;
        std::string lower = alg;
        for (auto& ch : lower) ch = std::tolower((unsigned char)ch);
        if (lower == "rc6")     return "RC6";
        if (lower == "serpent") return "Serpent";
        std::cout << "  Ошибка: введите RC6 или Serpent\n";
    }
}

std::string ask_key() {
    std::string keyHex;
    while (true) {
        std::cout << "Ключ (64 hex-символа): ";
        std::cin >> keyHex;
        if (keyHex.size() != 64) {
            std::cout << "  Ошибка: ключ должен быть 64 hex-символа (сейчас "<< keyHex.size() << ")\n";
            continue;
        }
        bool ok = true;
        for (char ch : keyHex)
            if (!std::isxdigit((unsigned char)ch)) { ok = false; break; }
        if (ok) return keyHex;
        std::cout << "  Ошибка: ключ должен содержать только 0-9, a-f, A-F\n";
    }
}

std::string ask_existing_file() {
    std::string path;
    while (true) {
        std::cout << "Файл: ";
        std::cin >> path;
        std::ifstream in(path, std::ios::binary);
        if (in.good()) return path;
        std::cout << "  Ошибка: не удалось открыть файл \"" << path << "\"\n";
    }
}

std::string ask_output_file() {
    std::string path;
    while (true) {
        std::cout << "Сохранить как: ";
        std::cin >> path;
        std::ofstream out(path, std::ios::binary);
        if (out.good()) return path;
        std::cout << "  Ошибка: не удалось открыть на запись \"" << path << "\"\n";
    }
}

size_t ask_index() {
    while (true) {
        std::cout << "ID: ";
        std::string line;
        std::cin >> line;
        try {
            size_t pos = 0;
            size_t val = std::stoul(line, &pos);
            if (pos != line.size()) throw std::invalid_argument("trailing");
            return val;
        } catch (...) {
            std::cout << "  Ошибка: введите число\n";
        }
    }
}

std::vector<uint8_t> parse_key(const std::string& hex) {
    std::vector<uint8_t> k;
    for (size_t i = 0; i < hex.size(); i += 2)
        k.push_back((uint8_t)std::stoul(hex.substr(i, 2), nullptr, 16));
    return k;
}

int main() {
    httplib::Client cli("localhost", 8081);
    std::string token;

    while (true) {
        std::cout << "\n1.Регистрация 2.Вход 3.Список 4.Загрузить 5.Скачать 6.Удалить 0.Выход\n> ";
        int c;
        if (!(std::cin >> c)) { 
            std::cin.clear(); 
            std::cin.ignore(1000, '\n'); 
            continue; }
        if (c == 0) break;
        if (c == 1) {
            std::string l, p;
            std::cout << "Логин: "; std::cin >> l;
            std::cout << "Пароль: "; std::cin >> p;
            if (l.empty() || p.empty()) { 
                std::cout << "Логин и пароль не должны быть пустыми\n"; 
                continue; }
            auto r = cli.Post("/register", l + ":" + p, "text/plain");
            std::cout << (r && r->status == 200 ? "OK\n" : "Ошибка (логин занят?)\n");
        }
        else if (c == 2) {
            std::string l, p;
            std::cout << "Логин: "; std::cin >> l;
            std::cout << "Пароль: "; std::cin >> p;
            auto r = cli.Post("/login", l + ":" + p, "text/plain");
            if (r && r->status == 200) { 
                token = r->body; 
                std::cout << "OK\n"; }
            else std::cout << "Неверные данные\n";
        }
        else if (c == 3) {
            if (token.empty()) { 
                std::cout << "Нужен вход\n"; 
                continue; }
            httplib::Headers h = {{"Authorization", "Bearer " + token}};
            auto r = cli.Get("/files", h);
            if (!r || r->status != 200) { 
                std::cout << "Ошибка\n"; 
                continue; }
            std::istringstream is(r->body);
            std::string line; size_t i = 0;
            while (std::getline(is, line)) {
                auto pos = line.rfind('|');
                if (pos == std::string::npos) continue;
                std::cout << i++ << ": " << line.substr(0, pos) << " (" << line.substr(pos + 1) << " b)\n";
            }
        }
        else if (c == 4) {
            if (token.empty()) { 
                std::cout << "Нужен вход\n"; 
                continue; }
            std::string path = ask_existing_file();
            std::string alg  = ask_algorithm();
            std::string keyHex = ask_key();
            auto key = parse_key(keyHex);
            auto data = pad(read_file(path));
            std::vector<uint8_t> out;
            if (alg == "RC6") {
                RC6 c(key);
                for (size_t i = 0; i < data.size(); i += 16) {
                    auto blk = std::vector<uint8_t>(data.begin()+i, data.begin()+i+16);
                    auto e = c.encrypt(blk);
                    out.insert(out.end(), e.begin(), e.end());
                }
            } else {
                Serpent c(key);
                for (size_t i = 0; i < data.size(); i += 16) {
                    auto blk = std::vector<uint8_t>(data.begin()+i, data.begin()+i+16);
                    auto e = c.encrypt(blk);
                    out.insert(out.end(), e.begin(), e.end());
                }
            }
            httplib::Headers h = {{"Authorization", "Bearer " + token}};
            std::string name = std::filesystem::path(path).filename().string();
            auto r = cli.Post(("/files?filename=" + name).c_str(), h, (const char*)out.data(), out.size(), "application/octet-stream");
            std::cout << (r && r->status == 200 ? "Загружено\n" : "Ошибка\n");
        }
        else if (c == 5) {
            if (token.empty()) { std::cout << "Нужен вход\n"; continue; }
            size_t idx = ask_index();
            std::string alg    = ask_algorithm();
            std::string keyHex = ask_key();
            std::string outPath = ask_output_file();
            auto key = parse_key(keyHex);
            httplib::Headers h = {{"Authorization", "Bearer " + token}};
            auto r = cli.Get(("/files/" + std::to_string(idx)).c_str(), h);
            if (!r || r->status != 200) { 
                std::cout << "Ошибка: файл не найден\n"; 
                continue; }
            std::vector<uint8_t> cipher(r->body.begin(), r->body.end());
            if (cipher.size() % 16 != 0) { 
                std::cout << "Ошибка: размер шифротекста не кратен 16\n"; 
                continue; }
            std::vector<uint8_t> plain;
            if (alg == "RC6") {
                RC6 c(key);
                for (size_t i = 0; i < cipher.size(); i += 16) {
                    auto blk = std::vector<uint8_t>(cipher.begin()+i, cipher.begin()+i+16);
                    auto d = c.decrypt(blk);
                    plain.insert(plain.end(), d.begin(), d.end());
                }
            } else {
                Serpent c(key);
                for (size_t i = 0; i < cipher.size(); i += 16) {
                    auto blk = std::vector<uint8_t>(cipher.begin()+i, cipher.begin()+i+16);
                    auto d = c.decrypt(blk);
                    plain.insert(plain.end(), d.begin(), d.end());
                }
            }
            write_file(outPath, unpad(plain));
            std::cout << "Сохранено\n";
        }
        else if (c == 6) {
            if (token.empty()) { 
                std::cout << "Нужен вход\n"; 
                continue; }
            size_t idx = ask_index();
            httplib::Headers h = {{"Authorization", "Bearer " + token}};
            auto r = cli.Delete(("/files/" + std::to_string(idx)).c_str(), h);
            std::cout << (r && r->status == 200 ? "Удалено\n" : "Ошибка\n");
        }
        else {
            std::cout << "Неизвестный пункт\n";
        }
    }
}