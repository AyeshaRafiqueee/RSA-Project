// rsa_web.cpp - NEW file for the UI bonus. One program = web server + your RSA code. No Python needed.
// It only calls functions declared in your rsa.h (Part B). Your own files are not changed.
// Visual Studio: add this file to a project with rsa.h + rsa.cpp (set C++17), then press Ctrl+F5.
// Build (Windows/MinGW): g++ -std=c++17 -O2 rsa.cpp rsa_web.cpp -o rsa_web -lws2_32
// Build (Mac/Linux)    : g++ -std=c++17 -O2 rsa.cpp rsa_web.cpp -o rsa_web
// Run: rsa_web   then open http://127.0.0.1:8080  (it also tries to open the browser)
#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#define NOMINMAX
#include <winsock2.h>
#pragma comment(lib, "ws2_32.lib")   // Visual Studio links Winsock automatically
typedef SOCKET sock_t;
#define CLOSESOCK closesocket
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int sock_t;
#define CLOSESOCK close
#endif
#include <cctype>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string>
#include "rsa.h"

static const char *PAGE = R"HTML(<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RSA Studio</title>
<link href="https://fonts.googleapis.com/css2?family=Raleway:wght@400;600&display=swap" rel="stylesheet">
<style>
:root{--w:#fff;--mid:#676f9d;--card:#424769;--bg:#2d3250;--acc:#f9b17a}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:#1b1f33;color:var(--w);font:400 15px Raleway,sans-serif;display:flex;align-items:center;justify-content:center;padding:20px}
.app{display:grid;grid-template-columns:200px 1fr;width:min(940px,100%);background:var(--bg);border-radius:18px;overflow:hidden;box-shadow:0 20px 50px #0008}
nav{background:var(--card);padding:28px 16px;display:flex;flex-direction:column;gap:6px}
nav h1{font-weight:600;font-size:20px;margin:0 0 20px 8px}nav h1 span{color:var(--acc)}
nav button{background:none;border:0;color:var(--w);opacity:.7;text-align:left;padding:11px 12px;border-radius:8px;font:600 14px Raleway,sans-serif;cursor:pointer}
nav button.on,nav button:hover{background:var(--mid);opacity:1}
main{padding:28px 32px}
h2{font-weight:600;margin:0 0 4px}p.sub{margin:0 0 18px;color:#c9cbe0;font-size:13px}
.tab{display:none}.tab.on{display:block}
label{display:block;font-size:12px;color:#c9cbe0;margin:12px 0 4px}
input,textarea{width:100%;background:var(--card);border:0;border-left:3px solid var(--mid);border-radius:6px;color:var(--w);padding:11px;font:inherit}
input:focus,textarea:focus{outline:0;border-left-color:var(--acc)}
.row{display:flex;gap:10px}.row>div{flex:1}
.btn{margin-top:18px;background:var(--acc);color:var(--bg);border:0;border-radius:6px;padding:11px 26px;font:600 14px Raleway,sans-serif;cursor:pointer;box-shadow:0 0 14px #f9b17a66}
.btn.mic{background:var(--mid);color:var(--w);box-shadow:none;margin-left:8px;padding:11px 14px}
.out{margin-top:20px;background:var(--card);border-radius:10px;padding:14px 16px;min-height:20px;word-break:break-all}
.out b{color:var(--acc);font-weight:600}.err{color:#ff8a8a}
.step{opacity:0;transform:translateY(8px);animation:in .5s forwards;margin:8px 0;padding:8px 10px;border-left:3px solid var(--acc);background:var(--bg);border-radius:4px}
@keyframes in{to{opacity:1;transform:none}}
@media(max-width:700px){.app{grid-template-columns:1fr}nav{flex-direction:row;flex-wrap:wrap}}
</style></head><body>
<div class="app">
<nav><h1>RSA <span>Studio</span></h1>
<button class="on" data-t="keys">1 · Keys</button><button data-t="enc">2 · Encrypt</button>
<button data-t="dec">3 · Decrypt</button><button data-t="brk">4 · Break a key</button></nav>
<main>
<section class="tab on" id="keys"><h2>Generate keys</h2><p class="sub">Choose two primes p, q and an exponent e.</p>
<div class="row"><div><label>p</label><input id="p" value="43"></div><div><label>q</label><input id="q" value="59"></div><div><label>e</label><input id="e" value="13"></div></div>
<button class="btn" onclick="genKeys()">Generate</button><div class="out" id="o1"></div></section>

<section class="tab" id="enc"><h2>Encrypt</h2><p class="sub">Type or speak a message. Watch each block go through M<sup>e</sup> mod n.</p>
<div class="row"><div><label>n</label><input id="en"></div><div><label>e</label><input id="ee"></div></div>
<label>Message</label><textarea id="msg" rows="2">Stop!</textarea>
<button class="btn" onclick="enc()">Encrypt</button><button class="btn mic" onclick="speak()" title="Voice input (Chrome)">🎤</button>
<div class="out" id="o2"></div></section>

<section class="tab" id="dec"><h2>Decrypt</h2><p class="sub">Paste ciphertext blocks and the private key d.</p>
<div class="row"><div><label>n</label><input id="dn"></div><div><label>d</label><input id="dd"></div></div>
<label>Ciphertext</label><textarea id="ct" rows="2"></textarea>
<button class="btn" onclick="dec()">Decrypt</button><div class="out" id="o3"></div></section>

<section class="tab" id="brk"><h2>Break a toy key</h2><p class="sub">Factor n by trial division, then recover d and the message.</p>
<div class="row"><div><label>n</label><input id="bn" value="1000036000099"></div><div><label>e</label><input id="be" value="65537"></div></div>
<label>Ciphertext</label><textarea id="bc" rows="2">0614157364221 0502078796304 0031583460315</textarea>
<button class="btn" onclick="brk()">Break it</button><div class="out" id="o4"></div></section>
</main></div>
<script>
const $=i=>document.getElementById(i);
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>{
 document.querySelectorAll('nav button,.tab').forEach(x=>x.classList.remove('on'));
 b.classList.add('on');$(b.dataset.t).classList.add('on')});
async function api(cmd,args,box){
 box.textContent='Working…';
 try{const r=await fetch('/api',{method:'POST',body:[cmd,...args].join('\n')});const j=await r.json();
  if(j.error){box.innerHTML='<span class="err">Error: '+j.error+'</span>';return null}return j}
 catch(e){box.innerHTML='<span class="err">Cannot reach server. Run rsa_web first.</span>';return null}}
async function genKeys(){const j=await api('keys',[$('p').value,$('q').value,$('e').value],$('o1'));if(!j)return;
 $('o1').innerHTML=`Public key: <b>n = ${j.n}, e = ${$('e').value}</b><br>φ(n) = ${j.phi}<br>Private key: <b>d = ${j.d}</b><br>Block size: <b>${j.k}</b> letters`;
 $('en').value=$('dn').value=j.n;$('ee').value=$('e').value;$('dd').value=j.d}
async function enc(){const j=await api('encrypt',[$('en').value,$('ee').value,$('msg').value],$('o2'));if(!j)return;
 const o=$('o2');o.innerHTML='Cleaned + padded: <b>'+j.clean+'</b>';
 j.steps.forEach((s,i)=>setTimeout(()=>{o.insertAdjacentHTML('beforeend',
  `<div class="step">Block "${s.letters}" → M = <b>${s.M}</b> → ${s.M}^${$('ee').value} mod ${$('en').value} = <b>${s.C}</b></div>`)},700*(i+1)));
 setTimeout(()=>{o.insertAdjacentHTML('beforeend','<div class="step">Ciphertext: <b>'+j.cipher+'</b></div>');$('ct').value=j.cipher},700*(j.steps.length+1))}
async function dec(){const j=await api('decrypt',[$('dn').value,$('dd').value,$('ct').value],$('o3'));
 if(j)$('o3').innerHTML='Message: <b>'+j.text+'</b>'}
async function brk(){const j=await api('break',[$('bn').value,$('be').value,$('bc').value],$('o4'));if(!j)return;
 $('o4').innerHTML=`p = <b>${j.p}</b>, q = <b>${j.q}</b><br>φ = ${j.phi}<br>Private key d = <b>${j.d}</b><br>Message: <b>${j.text}</b>`}
function speak(){const R=window.SpeechRecognition||window.webkitSpeechRecognition;
 if(!R){alert('Voice input needs Chrome or Edge');return}
 const r=new R();r.lang='en-US';r.onresult=e=>$('msg').value=e.results[0][0].transcript;r.start()}
</script></body></html>
)HTML";

static std::string esc(const std::string &s) {
    std::string o;
    for (char c : s) { if (c == '"' || c == '\\') o += '\\'; o += c; }
    return o;
}
static std::string trim(const std::string &s) {
    size_t a = s.find_first_not_of(" \r\n\t"), b = s.find_last_not_of(" \r\n\t");
    return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}
static uint64 num(const std::string &s) {
    if (s.empty() || s.size() > 19) throw std::invalid_argument("Please enter whole numbers only");
    for (char c : s) if (!std::isdigit((unsigned char)c)) throw std::invalid_argument("Please enter whole numbers only");
    return std::stoull(s);
}

// body = cmd \n a \n b \n c      (c may contain anything)
static std::string handle(const std::string &body) {
    try {
        std::string part[3]; size_t pos = 0;
        for (int i = 0; i < 3; i++) {
            size_t nl = body.find('\n', pos);
            if (nl == std::string::npos) { part[i] = body.substr(pos); pos = body.size(); }
            else { part[i] = body.substr(pos, nl - pos); pos = nl + 1; }
        }
        std::string cmd = trim(part[0]), A = trim(part[1]), B = trim(part[2]), C = body.substr(pos);
        std::ostringstream out;
        if (cmd == "keys") {
            uint64 p = num(A), q = num(B), e = num(trim(C)), n, d;
            generate_keys(p, q, e, n, d);
            out << "{\"n\":" << n << ",\"d\":" << d << ",\"phi\":" << (p - 1) * (q - 1)
                << ",\"k\":" << block_size(n) << "}";
        } else if (cmd == "encrypt") {
            uint64 n = num(A), e = num(B);
            std::string clean;
            for (unsigned char c : C) if (std::isalpha(c)) clean += (char)std::toupper(c);
            int k = block_size(n);
            while (clean.size() % (size_t)k) clean += 'X';
            out << "{\"clean\":\"" << clean << "\",\"steps\":[";
            for (size_t i = 0; i < clean.size(); i += k) {
                uint64 M = 0;
                for (int j = 0; j < k; j++) M = M * 100 + (uint64)(clean[i + j] - 'A');
                out << (i ? "," : "") << "{\"letters\":\"" << clean.substr(i, k) << "\",\"M\":" << M
                    << ",\"C\":" << encrypt(M, n, e) << "}";
            }
            out << "],\"cipher\":\"" << encrypt_text(C, n, e) << "\"}";
        } else if (cmd == "decrypt") {
            out << "{\"text\":\"" << esc(decrypt_text(C, num(A), num(B))) << "\"}";
        } else if (cmd == "break") {
            uint64 n = num(A), e = num(B), p = 2;
            while (p <= n / p && n % p != 0) p++;
            if (n % p != 0) throw std::invalid_argument("n is prime, cannot factor");
            uint64 q = n / p, phi = (p - 1) * (q - 1), d = mod_inverse(e, phi);
            out << "{\"p\":" << p << ",\"q\":" << q << ",\"phi\":" << phi << ",\"d\":" << d
                << ",\"text\":\"" << esc(decrypt_text(C, n, d)) << "\"}";
        } else throw std::invalid_argument("bad command");
        return out.str();
    } catch (const std::exception &ex) {
        return std::string("{\"error\":\"") + esc(ex.what()) + "\"}";
    }
}

static void reply(sock_t s, int code, const std::string &type, const std::string &body) {
    std::string h = "HTTP/1.1 " + std::to_string(code) + " OK\r\nContent-Type: " + type +
                    "\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n";
    std::string all = h + body;
    size_t sent = 0;
    while (sent < all.size()) {
        int r = send(s, all.data() + sent, (int)(all.size() - sent), 0);
        if (r <= 0) break;
        sent += (size_t)r;
    }
}

int main() {
#ifdef _WIN32
    WSADATA w; WSAStartup(MAKEWORD(2, 2), &w);
#endif
    sock_t srv = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1; setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, sizeof yes);
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(8080); a.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (bind(srv, (sockaddr *)&a, sizeof a) != 0 || listen(srv, 8) != 0) {
        std::cout << "Could not start on port 8080 (is another copy still running?)\n"; return 1;
    }
    std::cout << "RSA UI is running. Open  http://127.0.0.1:8080  (Ctrl+C to stop)" << std::endl;
#ifdef _WIN32
    std::system("start http://127.0.0.1:8080");
#elif defined(__APPLE__)
    std::system("open http://127.0.0.1:8080 &");
#else
    std::system("xdg-open http://127.0.0.1:8080 >/dev/null 2>&1 &");
#endif
    while (true) {
        sock_t c = accept(srv, nullptr, nullptr);
        if (c == (sock_t)-1) continue;
        std::string req; char buf[4096]; size_t need = 0; bool got = false;
        while (true) {
            int r = recv(c, buf, sizeof buf, 0);
            if (r <= 0) break;
            req.append(buf, r);
            size_t he = req.find("\r\n\r\n");
            if (he == std::string::npos) continue;
            if (!got) {
                got = true;
                std::string low = req.substr(0, he);
                for (char &ch : low) ch = (char)std::tolower((unsigned char)ch);
                size_t cl = low.find("content-length:");
                need = he + 4 + (cl == std::string::npos ? 0 : (size_t)std::atoi(low.c_str() + cl + 15));
            }
            if (req.size() >= need) break;
        }
        if (req.rfind("POST", 0) == 0) {
            size_t he = req.find("\r\n\r\n");
            reply(c, 200, "application/json", handle(he == std::string::npos ? "" : req.substr(he + 4)));
        } else if (req.find("favicon") != std::string::npos) reply(c, 200, "text/plain", "");
        else reply(c, 200, "text/html; charset=utf-8", PAGE);
        CLOSESOCK(c);
    }
}
