#pragma once
#include <cstdint>
#include <vector>
#include <cstring>
#include <algorithm>

class Serpent {
public:
    explicit Serpent(const std::vector<uint8_t>& key) {
        uint8_t k[32] = {0};
        std::memcpy(k, key.data(), std::min(key.size(), (size_t)32));
        if (key.size() < 32) k[key.size()] = 1;
        uint32_t w[140];
        for (int i = 0; i < 8; i++)
            w[i] = k[4*i] | (k[4*i+1]<<8) | (k[4*i+2]<<16) | (k[4*i+3]<<24);
        for (int i = 8; i < 140; i++) {
            uint32_t t = w[i-8] ^ w[i-5] ^ w[i-3] ^ w[i-1]
                       ^ 0x9e3779b9u ^ (uint32_t)(i-8);
            w[i] = rotl(t, 11);
        }
        for (int r = 0; r < 33; r++) {
            int sb = ((3 - r) % 8 + 8) % 8;
            for (int j = 0; j < 4; j++)
                K[r][j] = sbox(w[8 + 4*r + j], sb);
        }
    }

    std::vector<uint8_t> encrypt(const std::vector<uint8_t>& b) const {
        auto p = permute_bits(b, IP);
        uint32_t x0,x1,x2,x3;
        std::memcpy(&x0,p.data(),4);   std::memcpy(&x1,p.data()+4,4);
        std::memcpy(&x2,p.data()+8,4); std::memcpy(&x3,p.data()+12,4);
        for (int i = 0; i < 32; i++) {
            x0^=K[i][0]; x1^=K[i][1]; x2^=K[i][2]; x3^=K[i][3];
            int sb = i & 7;
            x0=sbox(x0,sb); x1=sbox(x1,sb); x2=sbox(x2,sb); x3=sbox(x3,sb);
            if (i < 31) {
                x0 = rotl(x0,13); x2 = rotl(x2,3);
                x1 = x1 ^ x0 ^ x2;
                x3 = x3 ^ x2 ^ (x0 << 3);
                x1 = rotl(x1,1); x3 = rotl(x3,7);
                x0 = x0 ^ x1 ^ x3;
                x2 = x2 ^ x3 ^ (x1 << 7);
                x0 = rotl(x0,5); x2 = rotl(x2,22);
            }
        }
        x0^=K[32][0]; x1^=K[32][1]; x2^=K[32][2]; x3^=K[32][3];
        std::vector<uint8_t> o(16);
        std::memcpy(o.data(),&x0,4);   std::memcpy(o.data()+4,&x1,4);
        std::memcpy(o.data()+8,&x2,4); std::memcpy(o.data()+12,&x3,4);
        return permute_bits(o, FP);
    }

    std::vector<uint8_t> decrypt(const std::vector<uint8_t>& b) const {
        auto p = permute_bits(b, IP);
        uint32_t x0,x1,x2,x3;
        std::memcpy(&x0,p.data(),4);   std::memcpy(&x1,p.data()+4,4);
        std::memcpy(&x2,p.data()+8,4); std::memcpy(&x3,p.data()+12,4);
        x0^=K[32][0]; x1^=K[32][1]; x2^=K[32][2]; x3^=K[32][3];
        for (int i = 31; i >= 0; i--) {
            if (i < 31) {
                x2 = rotr(x2,22); x0 = rotr(x0,5);
                x2 = x2 ^ x3 ^ (x1 << 7);
                x0 = x0 ^ x1 ^ x3;
                x3 = rotr(x3,7); x1 = rotr(x1,1);
                x3 = x3 ^ x2 ^ (x0 << 3);
                x1 = x1 ^ x0 ^ x2;
                x2 = rotr(x2,3); x0 = rotr(x0,13);
            }
            int sb = i & 7;
            x0=isbox(x0,sb); x1=isbox(x1,sb); x2=isbox(x2,sb); x3=isbox(x3,sb);
            x0^=K[i][0]; x1^=K[i][1]; x2^=K[i][2]; x3^=K[i][3];
        }
        std::vector<uint8_t> o(16);
        std::memcpy(o.data(),&x0,4);   std::memcpy(o.data()+4,&x1,4);
        std::memcpy(o.data()+8,&x2,4); std::memcpy(o.data()+12,&x3,4);
        return permute_bits(o, FP);
    }

private:
    uint32_t K[33][4];
    static uint32_t rotl(uint32_t x,int n){n&=31;return (x<<n)|(x>>(32-n));}
    static uint32_t rotr(uint32_t x,int n){n&=31;return (x>>n)|(x<<(32-n));}
    static uint32_t sbox(uint32_t x, int sb) {
        uint32_t r = 0;
        for (int j = 0; j < 8; j++)
            r |= (uint32_t)S[sb][(x >> (4*j)) & 0xF] << (4*j);
        return r;
    }
    static uint32_t isbox(uint32_t x, int sb) {
        uint32_t r = 0;
        for (int j = 0; j < 8; j++) {
            uint32_t nib = (x >> (4*j)) & 0xF;
            for (int v = 0; v < 16; v++)
                if (S[sb][v] == nib) { r |= (uint32_t)v << (4*j); break; }
        }
        return r;
    }
    static std::vector<uint8_t> permute_bits(const std::vector<uint8_t>& in, const int* P) {
        std::vector<uint8_t> out(16, 0);
        for (int i = 0; i < 128; i++) {
            int src = P[i];
            int val = (in[src/8] >> (src%8)) & 1;
            out[i/8] |= val << (i%8);
        }
        return out;
    }
    static const uint8_t S[8][16];
    static const int IP[128];
    static const int FP[128];
};

const uint8_t Serpent::S[8][16] = {
    {3,8,15,1,10,6,5,11,14,13,4,2,7,0,9,12},
    {15,12,2,7,9,0,5,10,1,11,14,8,6,13,3,4},
    {8,6,7,9,3,12,10,15,13,1,14,4,0,11,5,2},
    {0,15,11,8,12,9,6,3,13,1,2,4,10,7,5,14},
    {1,15,8,3,12,0,11,6,2,5,4,10,9,14,7,13},
    {15,5,2,11,4,10,9,12,0,3,14,8,13,6,7,1},
    {7,2,12,5,8,4,6,11,14,9,1,15,13,3,10,0},
    {1,13,15,0,14,8,2,11,7,4,12,10,9,3,5,6}
};

const int Serpent::IP[128] = {
    0,32,64,96,1,33,65,97,2,34,66,98,3,35,67,99,
    4,36,68,100,5,37,69,101,6,38,70,102,7,39,71,103,
    8,40,72,104,9,41,73,105,10,42,74,106,11,43,75,107,
    12,44,76,108,13,45,77,109,14,46,78,110,15,47,79,111,
    16,48,80,112,17,49,81,113,18,50,82,114,19,51,83,115,
    20,52,84,116,21,53,85,117,22,54,86,118,23,55,87,119,
    24,56,88,120,25,57,89,121,26,58,90,122,27,59,91,123,
    28,60,92,124,29,61,93,125,30,62,94,126,31,63,95,127};

const int Serpent::FP[128] = {
    0,4,8,12,16,20,24,28,32,36,40,44,48,52,56,60,
    64,68,72,76,80,84,88,92,96,100,104,108,112,116,120,124,
    1,5,9,13,17,21,25,29,33,37,41,45,49,53,57,61,
    65,69,73,77,81,85,89,93,97,101,105,109,113,117,121,125,
    2,6,10,14,18,22,26,30,34,38,42,46,50,54,58,62,
    66,70,74,78,82,86,90,94,98,102,106,110,114,118,122,126,
    3,7,11,15,19,23,27,31,35,39,43,47,51,55,59,63,
    67,71,75,79,83,87,91,95,99,103,107,111,115,119,123,127};