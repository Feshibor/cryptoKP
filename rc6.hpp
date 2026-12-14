#pragma once
#include <cstdint>
#include <vector>
#include <cstring>
#include <stdexcept>

class RC6 {
public:
    explicit RC6(const std::vector<uint8_t>& key) {
        if (key.size() != 32) throw std::invalid_argument("RC6 key must be 32 bytes");
        init(key);
    }

    std::vector<uint8_t> encrypt(const std::vector<uint8_t>& b) const {
        uint32_t A, B, C, D;
        std::memcpy(&A, b.data(), 4);   std::memcpy(&B, b.data()+4, 4);
        std::memcpy(&C, b.data()+8, 4); std::memcpy(&D, b.data()+12, 4);
        B += S[0]; D += S[1];
        for (int i = 1; i <= 20; ++i) {
            uint64_t t = rotl((uint64_t)B * (2*B+1), 5);
            uint64_t u = rotl((uint64_t)D * (2*D+1), 5);
            A = rotl(A ^ (uint32_t)t, (uint32_t)u) + S[2*i];
            C = rotl(C ^ (uint32_t)u, (uint32_t)t) + S[2*i+1];
            uint32_t tmp = A; A = B; B = C; C = D; D = tmp;
        }
        A += S[42]; C += S[43];
        std::vector<uint8_t> o(16);
        std::memcpy(o.data(), &A, 4);   std::memcpy(o.data()+4, &B, 4);
        std::memcpy(o.data()+8, &C, 4); std::memcpy(o.data()+12, &D, 4);
        return o;
    }

    std::vector<uint8_t> decrypt(const std::vector<uint8_t>& b) const {
        uint32_t A, B, C, D;
        std::memcpy(&A, b.data(), 4);   std::memcpy(&B, b.data()+4, 4);
        std::memcpy(&C, b.data()+8, 4); std::memcpy(&D, b.data()+12, 4);
        C -= S[43]; A -= S[42];
        for (int i = 20; i >= 1; --i) {
            uint32_t t = D; D = C; C = B; B = A; A = t;
            uint64_t u = rotl((uint64_t)D * (2*D+1), 5);
            uint64_t v = rotl((uint64_t)B * (2*B+1), 5);
            C = rotr(C - S[2*i+1], (uint32_t)v) ^ (uint32_t)u;
            A = rotr(A - S[2*i],   (uint32_t)u) ^ (uint32_t)v;
        }
        D -= S[1]; B -= S[0];
        std::vector<uint8_t> o(16);
        std::memcpy(o.data(), &A, 4);   std::memcpy(o.data()+4, &B, 4);
        std::memcpy(o.data()+8, &C, 4); std::memcpy(o.data()+12, &D, 4);
        return o;
    }

private:
    static constexpr uint32_t P = 0xB7E15163, Q = 0x9E3779B9;
    uint32_t S[44]{};
    static uint32_t rotl(uint32_t x, uint32_t n){n&=31;return (x<<n)|(x>>(32-n));}
    static uint32_t rotr(uint32_t x, uint32_t n){n&=31;return (x>>n)|(x<<(32-n));}

    void init(const std::vector<uint8_t>& key) {
        uint32_t L[8]{};
        for (int i=0;i<32;++i) L[i/4]=(L[i/4]<<8)|key[i];
        S[0]=P; for (int i=1;i<44;++i) S[i]=S[i-1]+Q;
        uint32_t A=0,B=0,i=0,j=0;
        for (int k=0;k<132;++k){
            A=S[i]=rotl(S[i]+A+B,3);
            B=L[j]=rotl(L[j]+A+B,A+B);
            i=(i+1)%44; j=(j+1)%8;
        }
    }
};