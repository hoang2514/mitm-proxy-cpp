#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <chrono>
#include <fstream>
#include <iostream>
#include <mutex>
#include <regex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include <algorithm>
#include <unordered_map>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/ssl.h>

using namespace std;

static const int BUFLEN = 65536;
static const int TIMEOUT_SECONDS = 60;
static bool PROXY_TRACE = false;
mutex printLock;

static bool FILTER_WHITELIST_MODE = false;
static vector<string> DOMAIN_WHITELIST;
static vector<string> DOMAIN_BLACKLIST;

static X509 *g_ca_cert = nullptr;
static EVP_PKEY *g_ca_pkey = nullptr;
static unordered_map<string, pair<X509*, EVP_PKEY*>> cert_cache;
static mutex cert_cache_mutex;

string base64_decode(const string &in) {
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO *bio = BIO_new_mem_buf(in.data(), in.size());
    bio = BIO_push(b64, bio);

    char buf[512];
    int len = BIO_read(bio, buf, sizeof(buf));
    BIO_free_all(bio);

    return string(buf, len);
}

bool check_user_pass(const string &user, const string &pass) {
    ifstream f("users.txt");
    string line;
    while (getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        auto p = line.find(':');
        if (p == string::npos) continue;
        if (line.substr(0, p) == user &&
            line.substr(p + 1) == pass)
            return true;
    }
    return false;
}

bool proxy_auth_ok(const vector<string> &lines) {
    for (auto &h : lines) {
        if (h.rfind("Proxy-Authorization:", 0) == 0) {
            auto p = h.find("Basic ");
            if (p == string::npos) return false;

            string decoded = base64_decode(h.substr(p + 6));
            auto c = decoded.find(':');
            if (c == string::npos) return false;

            return check_user_pass(
                decoded.substr(0, c),
                decoded.substr(c + 1)
            );
        }
    }
    return false;
}


void debugTrace(const string &s) {
    if (PROXY_TRACE) {
        lock_guard<mutex> l(printLock);
        cerr << "[TRACE] " << s << endl;
    }
}

void load_domain_list(const string &filename, vector<string> &outList) {
    ifstream f(filename);
    if (!f.is_open()) return;
    string line;
    while (getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        line.erase(remove_if(line.begin(), line.end(), ::isspace), line.end());
        if (!line.empty()) outList.push_back(line);
    }
    f.close();
}

bool is_domain_allowed(const string &host) {
    string h = host;
    transform(h.begin(), h.end(), h.begin(), ::tolower);

    if (FILTER_WHITELIST_MODE) {
        for (auto &d : DOMAIN_WHITELIST) {
            string dd = d;
            transform(dd.begin(), dd.end(), dd.begin(), ::tolower);
            if (h == dd || (h.size() > dd.size() && h.substr(h.size() - dd.size() - 1) == "." + dd))
                return true;
        }
        return false;
    } else {
        for (auto &d : DOMAIN_BLACKLIST) {
            string dd = d;
            transform(dd.begin(), dd.end(), dd.begin(), ::tolower);
            if (h == dd || (h.size() > dd.size() && h.substr(h.size() - dd.size() - 1) == "." + dd))
                return false;
        }
        return true;
    }
}

vector<string> split_lines(const string &s) {
    vector<string> lines;
    istringstream iss(s);
    string line;
    while (getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(line);
    }
    return lines;
}

void dump_request(const string &direction, const string &request_line, const string &headers, const string &body_preview) {
    lock_guard<mutex> l(printLock);
    cerr << string(80, '*') << "\n";
    auto now = chrono::system_clock::to_time_t(chrono::system_clock::now());
    cerr << direction << " : " << ctime(&now);
    cerr << " Line: " << request_line << "\n";
    cerr << "Headers:\n";
    vector<string> hs = split_lines(headers);
    for (auto &h : hs) cerr << "\t" << h << "\n";
    if (!body_preview.empty()) {
        cerr << "Body preview: " << body_preview.substr(0, 200) << "\n";
    }
}

int create_listen_socket(const string &bindSpec) {
    string host = "0.0.0.0";
    string portStr = "8880";
    auto pos = bindSpec.find(':');
    if (pos != string::npos) {
        host = bindSpec.substr(0, pos);
        portStr = bindSpec.substr(pos + 1);
    }
    struct addrinfo hints{}, *res;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0) {
        perror("getaddrinfo");
        return -1;
    }
    int listenfd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (listenfd < 0) {
        perror("socket");
        freeaddrinfo(res);
        return -1;
    }
    int on = 1;
    setsockopt(listenfd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (bind(listenfd, res->ai_addr, res->ai_addrlen) != 0) {
        perror("bind");
        close(listenfd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);
    if (listen(listenfd, SOMAXCONN) != 0) {
        perror("listen");
        close(listenfd);
        return -1;
    }
    return listenfd;
}

bool connect_to_host(const string &host, const string &port, int &outSock) {
    struct addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0) {
        return false;
    }
    int sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sock < 0) {
        freeaddrinfo(res);
        return false;
    }
    if (connect(sock, res->ai_addr, res->ai_addrlen) != 0) {
        close(sock);
        freeaddrinfo(res);
        return false;
    }
    freeaddrinfo(res);
    outSock = sock;
    return true;
}

bool read_headers(int sock, string &outHeaders, string &outInitialBody) {
    outHeaders.clear();
    outInitialBody.clear();
    char buf[BUFLEN];
    string accum;
    while (true) {
        ssize_t r = recv(sock, buf, sizeof(buf), 0);
        if (r <= 0) return false;
        accum.append(buf, r);
        size_t hdr_end = accum.find("\r\n\r\n");
        if (hdr_end != string::npos) {
            outHeaders = accum.substr(0, hdr_end);
            outInitialBody = accum.substr(hdr_end + 4);
            return true;
        }
        if (accum.size() > 10 * 1024 * 1024) return false;
    }
}

bool read_remaining(int sock, string &buf, size_t expected) {
    char tmp[BUFLEN];
    while (buf.size() < expected) {
        ssize_t r = recv(sock, tmp, sizeof(tmp), 0);
        if (r <= 0) return false;
        buf.append(tmp, r);
    }
    return true;
}

bool load_ca_from_files(const string &ca_cert_path, const string &ca_key_path) {
    FILE *f = fopen(ca_cert_path.c_str(), "r");
    if (!f) {
        cerr << "Failed to open CA cert: " << ca_cert_path << "\n";
        return false;
    }
    X509 *cert = PEM_read_X509(f, nullptr, nullptr, nullptr);
    fclose(f);
    if (!cert) {
        cerr << "Failed to read CA cert\n";
        return false;
    }
    f = fopen(ca_key_path.c_str(), "r");
    if (!f) {
        X509_free(cert);
        cerr << "Failed to open CA key: " << ca_key_path << "\n";
        return false;
    }
    EVP_PKEY *pkey = PEM_read_PrivateKey(f, nullptr, nullptr, nullptr);
    fclose(f);
    if (!pkey) {
        X509_free(cert);
        cerr << "Failed to read CA key\n";
        return false;
    }
    g_ca_cert = cert;
    g_ca_pkey = pkey;
    return true;
}

X509_NAME *make_subject_name(const string &host) {
    X509_NAME *name = X509_NAME_new();
    if(!name) return nullptr;
    X509_NAME_add_entry_by_txt(name, "C",  MBSTRING_ASC, (unsigned char *)"VN", -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "O",  MBSTRING_ASC, (unsigned char *)"MITM Proxy", -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (unsigned char *)host.c_str(), -1, -1, 0);
    return name;
}

EVP_PKEY* generate_rsa_key(int bits=2048) {
    EVP_PKEY *pkey = nullptr;
    RSA *rsa = RSA_new();
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);
    if (RSA_generate_key_ex(rsa, bits, e, nullptr) != 1) {
        RSA_free(rsa);
        BN_free(e);
        return nullptr;
    }
    BN_free(e);
    pkey = EVP_PKEY_new();
    if (!EVP_PKEY_assign_RSA(pkey, rsa)) {
        EVP_PKEY_free(pkey);
        RSA_free(rsa);
        return nullptr;
    }
    return pkey;
}

static void add_ext(X509 *cert, int nid, const char *value) {
    X509_EXTENSION *ex = X509V3_EXT_conf_nid(nullptr, nullptr, nid, (char*)value);
    if (!ex) return;
    X509_add_ext(cert, ex, -1);
    X509_EXTENSION_free(ex);
}

bool generate_cert_for_host(const string &host, X509 **out_cert, EVP_PKEY **out_pkey) {
    lock_guard<mutex> l(cert_cache_mutex);
    auto it = cert_cache.find(host);
    if (it != cert_cache.end()) {
        X509_up_ref(it->second.first);
        EVP_PKEY_up_ref(it->second.second);
        *out_cert = it->second.first;
        *out_pkey = it->second.second;
        return true;
    }

    EVP_PKEY *pkey = generate_rsa_key(2048);
    if (!pkey) {
        cerr << "Failed to generate RSA key\n";
        return false;
    }
    X509 *x = X509_new();
    ASN1_INTEGER_set(X509_get_serialNumber(x), (long)time(nullptr));
    X509_gmtime_adj(X509_get_notBefore(x), 0);
    X509_gmtime_adj(X509_get_notAfter(x), 31536000L);
    X509_set_pubkey(x, pkey);

    X509_NAME *subj = make_subject_name(host);
    if (!subj) {
        EVP_PKEY_free(pkey);
        X509_free(x);
        return false;
    }
    X509_set_subject_name(x, subj);
    X509_set_issuer_name(x, X509_get_subject_name(g_ca_cert));

    add_ext(x, NID_basic_constraints, "CA:FALSE");
    add_ext(x, NID_key_usage, "digitalSignature,keyEncipherment");
    string san = "DNS:" + host;
    add_ext(x, NID_subject_alt_name, san.c_str());

    if (!X509_sign(x, g_ca_pkey, EVP_sha256())) {
        cerr << "Failed to sign cert\n";
        EVP_PKEY_free(pkey);
        X509_free(x);
        X509_NAME_free(subj);
        return false;
    }
    X509_NAME_free(subj);

    X509_up_ref(x);
    EVP_PKEY_up_ref(pkey);
    cert_cache[host] = make_pair(x, pkey);

    *out_cert = x;
    *out_pkey = pkey;
    return true;
}

SSL_CTX* create_server_ssl_ctx_with_cert(X509 *cert, EVP_PKEY *pkey) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return nullptr;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    SSL_CTX_set_ecdh_auto(ctx, 1);
#else
#endif
    if (SSL_CTX_use_certificate(ctx, cert) != 1) {
        SSL_CTX_free(ctx);
        return nullptr;
    }
    if (SSL_CTX_use_PrivateKey(ctx, pkey) != 1) {
        SSL_CTX_free(ctx);
        return nullptr;
    }
    return ctx;
}

SSL_CTX* create_client_ssl_ctx() {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return nullptr;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    return ctx;
}

void mitm_relay_ssl(SSL *ssl_client, SSL *ssl_upstream, const string &host) {
    char buf[BUFLEN];
    int client_fd = SSL_get_fd(ssl_client);
    int up_fd = SSL_get_fd(ssl_upstream);
    fd_set rfds;

    while (true) {
        FD_ZERO(&rfds);
        FD_SET(client_fd, &rfds);
        FD_SET(up_fd, &rfds);
        int maxfd = max(client_fd, up_fd) + 1;
        int rv = select(maxfd, &rfds, nullptr, nullptr, nullptr);
        if (rv <= 0) break;

        if (FD_ISSET(client_fd, &rfds)) {
            int r = SSL_read(ssl_client, buf, sizeof(buf));
            if (r <= 0) break;

            if (!is_domain_allowed(host)) {
                string body =
                    "<html><head><title>Blocked</title></head>"
                    "<body style='font-family: sans-serif;'>"
                    "<h1>HTTPS Blocked</h1>"
                    "<p>Truy cập đến <b>" + host + "</b> đã bị chặn bởi proxy.</p>"
                    "</body></html>";
                ostringstream resp;
                resp << "HTTP/1.1 403 Forbidden\r\n"
                     << "Content-Type: text/html; charset=utf-8\r\n"
                     << "Content-Length: " << body.size() << "\r\n"
                     << "Connection: close\r\n\r\n"
                     << body;
                string rs = resp.str();
                SSL_write(ssl_client, rs.data(), rs.size());
                break;
            }

            int w = SSL_write(ssl_upstream, buf, r);
            if (w <= 0) break;
        }

        if (FD_ISSET(up_fd, &rfds)) {
            int r = SSL_read(ssl_upstream, buf, sizeof(buf));
            if (r <= 0) break;
            int w = SSL_write(ssl_client, buf, r);
            if (w <= 0) break;
        }
    }
}

void handle_client(int clientSock, const string localSpec) {
    struct timeval tv;
    tv.tv_sec = TIMEOUT_SECONDS;
    tv.tv_usec = 0;
    setsockopt(clientSock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof tv);

    string headers, initialBody;
    if (!read_headers(clientSock, headers, initialBody)) {
        close(clientSock);
        return;
    }

    vector<string> lines = split_lines(headers);

    if (!proxy_auth_ok(lines)) {
        string resp =
            "HTTP/1.1 407 Proxy Authentication Required\r\n"
            "Proxy-Authenticate: Basic realm=\"MyProxy\"\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n";

        send(clientSock, resp.data(), resp.size(), 0);
        close(clientSock);
        return;
    }

    if (lines.empty()) {
        close(clientSock);
        return;
    }

    string requestLine = lines[0];
    istringstream rl(requestLine);
    string method, uri, version;
    rl >> method >> uri >> version;

    string hostHeader;
    for (size_t i = 1; i < lines.size(); ++i) {
        string &h = lines[i];
        size_t p = h.find(':');
        if (p != string::npos) {
            string name = h.substr(0, p);
            string val = h.substr(p + 1);
            while (!val.empty() && isspace(val.front())) val.erase(0, 1);
            while (!val.empty() && isspace(val.back())) val.pop_back();
            if (strcasecmp(name.c_str(), "Host") == 0) hostHeader = val;
        }
    }

    string targetHost, targetPort, targetPath, scheme;
    bool parsedAbsolute = false;
    if (method == "CONNECT") {
        size_t pos = uri.find(':');
        if (pos != string::npos) {
            targetHost = uri.substr(0, pos);
            targetPort = uri.substr(pos + 1);
        } else {
            targetHost = uri;
            targetPort = "443";
        }
        targetPath = "";
        scheme = "https";
    } else {
        if (uri.rfind("http://", 0) == 0 || uri.rfind("https://", 0) == 0) {
            parsedAbsolute = true;
            regex re("^(https?)://([^/:]+)(:([0-9]+))?(.*)$", regex_constants::icase);
            smatch m;
            if (regex_match(uri, m, re)) {
                scheme = m[1];
                targetHost = m[2];
                targetPort = m[4].matched ? m[4].str() : (scheme == "https" ? "443" : "80");
                targetPath = m[5].matched ? m[5].str() : "/";
            } else {
                parsedAbsolute = false;
            }
        }
        if (!parsedAbsolute) {
            if (!hostHeader.empty()) {
                size_t p = hostHeader.find(':');
                if (p != string::npos) {
                    targetHost = hostHeader.substr(0, p);
                    targetPort = hostHeader.substr(p + 1);
                } else {
                    targetHost = hostHeader;
                    targetPort = "80";
                }
            } else {
                string resp = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
                send(clientSock, resp.data(), resp.size(), 0);
                close(clientSock);
                return;
            }
            targetPath = uri;
            scheme = "http";
        }
    }

    if (!is_domain_allowed(targetHost)) {
        lock_guard<mutex> l(printLock);
        cerr << "[FILTER] Blocked: " << targetHost << " (method=" << method << ")\n";

        if (method != "CONNECT") {
            string body =
                "<html><head><title>Blocked</title></head>"
                "<body style='font-family: sans-serif;'>"
                "<h1>HTTP Request Blocked</h1>"
                "<p>Truy cập đến <b>" + targetHost + "</b> đã bị chặn bởi proxy.</p>"
                "</body></html>";
            ostringstream resp;
            resp << "HTTP/1.1 403 Forbidden\r\n"
                 << "Content-Type: text/html; charset=utf-8\r\n"
                 << "Content-Length: " << body.size() << "\r\n"
                 << "Connection: close\r\n\r\n"
                 << body;
            string rs = resp.str();
            send(clientSock, rs.data(), rs.size(), 0);
            close(clientSock);
            return;
        }
    }

    dump_request(">>> REQ", requestLine, headers, initialBody.substr(0, min<size_t>(initialBody.size(), 512)));

    if (method == "CONNECT") {
        int remoteSock = -1;
        if (!connect_to_host(targetHost, targetPort, remoteSock)) {
            string resp = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
            send(clientSock, resp.data(), resp.size(), 0);
            close(clientSock);
            return;
        }

        SSL_CTX *ctx_up = create_client_ssl_ctx();
        if (!ctx_up) {
            close(remoteSock);
            close(clientSock);
            return;
        }
        SSL *ssl_up = SSL_new(ctx_up);
        SSL_set_tlsext_host_name(ssl_up, targetHost.c_str());
        SSL_set_fd(ssl_up, remoteSock);
        if (SSL_connect(ssl_up) <= 0) {
            SSL_free(ssl_up);
            SSL_CTX_free(ctx_up);
            close(remoteSock);
            string resp = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
            send(clientSock, resp.data(), resp.size(), 0);
            close(clientSock);
            return;
        }

        X509 *srv_cert = nullptr;
        EVP_PKEY *srv_pkey = nullptr;
        if (!g_ca_cert || !g_ca_pkey) {
            string ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
            send(clientSock, ok.data(), ok.size(), 0);
            close(remoteSock);
            close(clientSock);
            SSL_shutdown(ssl_up);
            SSL_free(ssl_up);
            SSL_CTX_free(ctx_up);
            return;
        }

        if (!generate_cert_for_host(targetHost, &srv_cert, &srv_pkey)) {
            SSL_free(ssl_up);
            SSL_CTX_free(ctx_up);
            close(remoteSock);
            string resp = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
            send(clientSock, resp.data(), resp.size(), 0);
            close(clientSock);
            return;
        }

        SSL_CTX *ctx_down = create_server_ssl_ctx_with_cert(srv_cert, srv_pkey);
        if (!ctx_down) {
            X509_free(srv_cert);
            EVP_PKEY_free(srv_pkey);
            SSL_free(ssl_up);
            SSL_CTX_free(ctx_up);
            close(remoteSock);
            string resp = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
            send(clientSock, resp.data(), resp.size(), 0);
            close(clientSock);
            return;
        }

        string ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
        send(clientSock, ok.data(), ok.size(), 0);

        SSL *ssl_down = SSL_new(ctx_down);
        SSL_set_fd(ssl_down, clientSock);
        if (SSL_accept(ssl_down) <= 0) {
            SSL_free(ssl_down);
            SSL_CTX_free(ctx_down);
            X509_free(srv_cert);
            EVP_PKEY_free(srv_pkey);
            SSL_free(ssl_up);
            SSL_CTX_free(ctx_up);
            close(remoteSock);
            close(clientSock);
            return;
        }

        mitm_relay_ssl(ssl_down, ssl_up, targetHost);

        SSL_shutdown(ssl_down);
        SSL_shutdown(ssl_up);
        SSL_free(ssl_down);
        SSL_free(ssl_up);
        SSL_CTX_free(ctx_down);
        SSL_CTX_free(ctx_up);
        X509_free(srv_cert);
        EVP_PKEY_free(srv_pkey);
        close(remoteSock);
        close(clientSock);
        return;
    }

    int remoteSock;
    if (!connect_to_host(targetHost, targetPort, remoteSock)) {
        string resp = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
        send(clientSock, resp.data(), resp.size(), 0);
        close(clientSock);
        return;
    }

    string outgoingRequestLine = method + " " + targetPath + " " + version + "\r\n";
    ostringstream outHeaders;
    outHeaders << "Host: " << targetHost;
    if (!(targetPort == "80" || targetPort == "443")) outHeaders << ":" << targetPort;
    outHeaders << "\r\n";
    for (size_t i = 1; i < lines.size(); ++i) {
        string &h = lines[i];
        size_t p = h.find(':');
        if (p == string::npos) continue;
        string name = h.substr(0, p);
        string nameLow = name;
        transform(nameLow.begin(), nameLow.end(), nameLow.begin(), ::tolower);
        if (nameLow == "proxy-connection" || nameLow == "host") continue;
        outHeaders << h << "\r\n";
    }
    outHeaders << "\r\n";
    string fullOut = outgoingRequestLine + outHeaders.str();
    send(remoteSock, fullOut.data(), fullOut.size(), 0);
    if (!initialBody.empty()) send(remoteSock, initialBody.data(), initialBody.size(), 0);

    string respHeaders, respBody;
    if (!read_headers(remoteSock, respHeaders, respBody)) {
        close(remoteSock);
        close(clientSock);
        return;
    }
    dump_request("<<< RESP", "(response)", respHeaders, respBody.substr(0, min<size_t>(respBody.size(), 512)));
    string fullResp = respHeaders + "\r\n\r\n" + respBody;
    send(clientSock, fullResp.data(), fullResp.size(), 0);
    close(remoteSock);
    close(clientSock);
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);

    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
    ERR_load_BIO_strings();
    ERR_load_crypto_strings();
    if (SSL_library_init() < 0) {
        cerr << "Failed to init OpenSSL\n";
        return 1;
    }

    string localSpec = getenv("PROXY_LOCAL") ? string(getenv("PROXY_LOCAL")) : "127.0.0.1:8880";
    PROXY_TRACE = getenv("PROXY_TRACE") != nullptr;
    const char *mode = getenv("PROXY_MODE");

    if (mode && string(mode) == "whitelist") {
        FILTER_WHITELIST_MODE = true;
        cerr << "[MODE] Whitelist mode enabled\n";
    } else {
        FILTER_WHITELIST_MODE = false;
        cerr << "[MODE] Blacklist mode enabled\n";
    }

    load_domain_list("whitelist.txt", DOMAIN_WHITELIST);
    load_domain_list("blacklist.txt", DOMAIN_BLACKLIST);
    cerr << "[INFO] Loaded " << DOMAIN_WHITELIST.size() << " whitelist domains, "
         << DOMAIN_BLACKLIST.size() << " blacklist domains.\n";

    if (!load_ca_from_files("ca_cert.pem", "ca_key.pem")) {
        cerr << "[WARN] Failed to load CA (ca_cert.pem / ca_key.pem). MITM disabled.\n";
    } else {
        cerr << "[INFO] Loaded CA cert/key for MITM.\n";
    }

    int listenfd = create_listen_socket(localSpec);
    if (listenfd < 0) return 1;
    cerr << "[INFO] Proxy listening on " << localSpec << endl;

    while (true) {
        struct sockaddr_storage cliaddr;
        socklen_t clilen = sizeof(cliaddr);
        int clientSock = accept(listenfd, (struct sockaddr *)&cliaddr, &clilen);
        if (clientSock < 0) {
            perror("accept");
            continue;
        }
        thread t(handle_client, clientSock, localSpec);
        t.detach();
    }

    close(listenfd);

    if (g_ca_cert) X509_free(g_ca_cert);
    if (g_ca_pkey) EVP_PKEY_free(g_ca_pkey);
    for (auto &p : cert_cache) {
        if (p.second.first) X509_free(p.second.first);
        if (p.second.second) EVP_PKEY_free(p.second.second);
    }

    return 0;
}
