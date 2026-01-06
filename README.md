#  C++ HTTP/HTTPS Proxy with MITM, Authentication & Domain Filtering

Một **HTTP/HTTPS Proxy Server viết bằng C++** hỗ trợ xác thực, lọc domain và HTTPS MITM sử dụng OpenSSL.  
---

## Tính năng chính

### Proxy Authentication
- Basic Authentication
- Danh sách user/password trong `users.txt`

### HTTP Proxy
- Forward HTTP request/response
- Rewrite request line đúng chuẩn proxy

### HTTPS MITM
- MITM HTTPS bằng CA tự ký
- Tự động sinh certificate cho từng domain
- Cache certificate để tăng hiệu năng
- TLS ≥ 1.2

### Lọc domain
- **Blacklist mode** (mặc định)
- **Whitelist mode**
- Áp dụng cho cả HTTP và HTTPS

### Logging & Debug
- Log request/response
- Bật bằng `PROXY_TRACE=1`

---

## Biên dịch

### Yêu cầu
- Linux
- g++ (C++17)
- OpenSSL

```bash
sudo apt install g++ libssl-dev
```

### Build
```bash
g++ -std=c++17 simple_proxy_forward.cpp -o simple_proxy_forward -lssl -lcrypto -lpthread
```

---

## Chạy proxy

```bash
./simple_proxy_forward
```

Hoặc dùng biến môi trường:

```bash
export PROXY_LOCAL=127.0.0.1:8880
export PROXY_MODE=blacklist   # hoặc whitelist
export PROXY_TRACE=1
./simple_proxy_forward
```

---

## HTTPS MITM – CA setup

### Tạo CA
```bash
openssl genrsa -out ca_key.pem 2048
openssl req -x509 -new -nodes -key ca_key.pem -sha256 -days 3650 -out ca_cert.pem
```

### Import CA (Linux)
```bash
sudo cp ca_cert.pem /usr/local/share/ca-certificates/myproxy.crt
sudo update-ca-certificates
```

---

## Test

```bash
curl -x http://admin:123456@127.0.0.1:8880 http://example.com
curl -x http://admin:123456@127.0.0.1:8880 https://google.com -k
```
