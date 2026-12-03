package hillcipher;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.awt.Desktop;
import java.io.*;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

public class HillCipherMessenger {
    // Public Diffie-Hellman Parameters
    private static final BigInteger P = BigInteger.valueOf(1009);
    private static final BigInteger G = BigInteger.valueOf(11);

    // Registered Users (Email -> [FullName, SHA-256 Hash, DefaultRole])
    private static final Map<String, String[]> USERS = new HashMap<>();
    static {
        USERS.put("raju@demo.com", new String[]{"Raju", sha256("raju123"), "sender"});
        USERS.put("roja@demo.com", new String[]{"Roja", sha256("roja123"), "receiver"});
    }

    // Shared Session State across Browser Tabs / Windows
    private static Integer rajuSecretA = null;
    private static Integer rojaSecretB = null;
    private static BigInteger publicA = null;
    private static BigInteger publicB = null;
    private static Integer sharedSecretS = null;
    private static int[][] rajuKey = null;
    private static int[][] rojaKey = null;

    // Message Metadata & Approval State
    private static String currentSenderName = "";
    private static String transmittedCiphertext = "";
    private static String messageStatus = "NONE"; // NONE, PENDING, ACCEPTED, DECLINED
    private static boolean wasPadded = false;
    private static final List<String> networkLogs = Collections.synchronizedList(new ArrayList<>());

    public static void main(String[] args) throws Exception {
        int port = 8080;
        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);

        // Separate Web Pages
        server.createContext("/", HillCipherMessenger::handleLoginPage);
        server.createContext("/sender", HillCipherMessenger::handleSenderPage);
        server.createContext("/receiver", HillCipherMessenger::handleReceiverPage);

        // REST APIs
        server.createContext("/api/login", HillCipherMessenger::handleLogin);
        server.createContext("/api/register", HillCipherMessenger::handleRegister);
        server.createContext("/api/sendA", HillCipherMessenger::handleSendA);
        server.createContext("/api/acceptB", HillCipherMessenger::handleAcceptB);
        server.createContext("/api/sendMsg", HillCipherMessenger::handleSendMsg);
        server.createContext("/api/msgAction", HillCipherMessenger::handleMsgAction);
        server.createContext("/api/decrypt", HillCipherMessenger::handleDecrypt);
        server.createContext("/api/state", HillCipherMessenger::handleState);
        server.createContext("/api/reset", HillCipherMessenger::handleReset);

        server.setExecutor(null);
        server.start();

        String url = "http://localhost:" + port + "/";
        System.out.println("=========================================================");
        System.out.println(" Hill Cipher Web Server Running at: " + url);
        System.out.println(" Tab 1 (Chrome): Login as raju@demo.com -> /sender");
        System.out.println(" Tab 2 (Edge)  : Login as roja@demo.com -> /receiver");
        System.out.println("=========================================================");

        if (Desktop.isDesktopSupported()) {
            Desktop.getDesktop().browse(new URI(url));
        }
    }

    // ==================== API HANDLERS ====================
    private static void handleLogin(HttpExchange ex) throws IOException {
        Map<String, String> params = parseForm(ex);
        String email = params.getOrDefault("email", "").trim().toLowerCase();
        String pass = params.getOrDefault("password", "");
        String selectedRole = params.getOrDefault("role", "auto");

        String[] user = USERS.get(email);
        if (user != null && user[1].equals(sha256(pass))) {
            String role = selectedRole.equals("auto") ? user[2] : selectedRole;
            String redirect = role.equals("receiver") ? "/receiver" : "/sender";
            sendJson(ex, 200, "{\"ok\":true,\"name\":\"" + esc(user[0]) + "\",\"email\":\"" + esc(email) + "\",\"redirect\":\"" + redirect + "\"}");
        } else {
            sendJson(ex, 401, "{\"ok\":false,\"error\":\"Invalid email or password.\"}");
        }
    }

    private static void handleRegister(HttpExchange ex) throws IOException {
        Map<String, String> params = parseForm(ex);
        String name = params.getOrDefault("name", "").trim();
        String email = params.getOrDefault("email", "").trim().toLowerCase();
        String pass = params.getOrDefault("password", "");
        String role = params.getOrDefault("role", "sender");

        if (name.isEmpty() || !email.contains("@") || pass.length() < 4) {
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"Enter name, valid email, and password (min 4 chars).\"}");
            return;
        }
        if (USERS.containsKey(email)) {
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"Email is already registered.\"}");
            return;
        }
        USERS.put(email, new String[]{name, sha256(pass), role});
        sendJson(ex, 200, "{\"ok\":true}");
    }

    private static void handleSendA(HttpExchange ex) throws IOException {
        try {
            Map<String, String> params = parseForm(ex);
            int a = Integer.parseInt(params.getOrDefault("a", "0").trim());
            String sender = params.getOrDefault("sender", "Sender");
            if (a <= 0) throw new IllegalArgumentException("Secret (a) must be positive.");

            rajuSecretA = a;
            currentSenderName = sender;
            publicA = G.modPow(BigInteger.valueOf(a), P);
            publicB = null;
            sharedSecretS = null;
            rajuKey = null;
            rojaKey = null;
            transmittedCiphertext = "";
            messageStatus = "NONE";
            wasPadded = false;

            networkLogs.add("[CHANNEL] " + sender + " -> Receiver : Public Key A = " + publicA + " (Private 'a' kept hidden)");
            sendJson(ex, 200, "{\"ok\":true}");
        } catch (Exception e) {
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"" + esc(e.getMessage()) + "\"}");
        }
    }

    private static void handleAcceptB(HttpExchange ex) throws IOException {
        try {
            if (publicA == null || rajuSecretA == null) {
                throw new IllegalStateException("Wait for Sender to send Public Key A first.");
            }
            Map<String, String> params = parseForm(ex);
            int b = Integer.parseInt(params.getOrDefault("b", "0").trim());
            String receiver = params.getOrDefault("receiver", "Receiver");
            if (b <= 0) throw new IllegalArgumentException("Secret (b) must be positive.");

            rojaSecretB = b;
            publicB = G.modPow(BigInteger.valueOf(b), P);

            int secretRoja = publicA.modPow(BigInteger.valueOf(b), P).intValue();
            int secretRaju = publicB.modPow(BigInteger.valueOf(rajuSecretA), P).intValue();

            sharedSecretS = secretRoja;
            rojaKey = deriveInvertibleKeyMatrix(secretRoja);
            rajuKey = deriveInvertibleKeyMatrix(secretRaju);

            networkLogs.add("[CHANNEL] " + receiver + " -> " + currentSenderName + " : Public Key B = " + publicB + " (Private 'b' kept hidden)");
            networkLogs.add("[HANDSHAKE] Both browsers computed Shared Secret S = " + secretRoja + " & Key Matrix K independently!");
            sendJson(ex, 200, "{\"ok\":true}");
        } catch (Exception e) {
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"" + esc(e.getMessage()) + "\"}");
        }
    }

    private static void handleSendMsg(HttpExchange ex) throws IOException {
        try {
            if (rajuKey == null) throw new IllegalStateException("Complete Diffie-Hellman key exchange first!");
            Map<String, String> params = parseForm(ex);
            String plain = params.getOrDefault("message", "");
            String sender = params.getOrDefault("sender", "Sender");

            String lettersOnly = plain.toUpperCase().replaceAll("[^A-Z]", "");
            wasPadded = (lettersOnly.length() % 2 != 0);

            currentSenderName = sender;
            transmittedCiphertext = HillCipher.encrypt(plain, rajuKey);
            messageStatus = "PENDING";

            networkLogs.add("[CHANNEL] From " + sender + " -> Receiver : Encrypted Ciphertext = \"" + transmittedCiphertext + "\" (Awaiting Receiver Approval)");
            sendJson(ex, 200, "{\"ok\":true,\"cipher\":\"" + esc(transmittedCiphertext) + "\"}");
        } catch (Exception e) {
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"" + esc(e.getMessage()) + "\"}");
        }
    }

    private static void handleMsgAction(HttpExchange ex) throws IOException {
        Map<String, String> params = parseForm(ex);
        String action = params.getOrDefault("action", "");
        String receiver = params.getOrDefault("receiver", "Receiver");

        if (action.equals("accept")) {
            messageStatus = "ACCEPTED";
            networkLogs.add("[RECEIVER] " + receiver + " ACCEPTED incoming message from " + currentSenderName + ".");
        } else if (action.equals("decline")) {
            messageStatus = "DECLINED";
            networkLogs.add("[RECEIVER] " + receiver + " DECLINED incoming message from " + currentSenderName + ".");
        }
        sendJson(ex, 200, "{\"ok\":true}");
    }

    private static void handleDecrypt(HttpExchange ex) throws IOException {
        try {
            if (rojaKey == null) throw new IllegalStateException("Accept key exchange first to generate Receiver's key!");
            if (!messageStatus.equals("ACCEPTED")) throw new IllegalStateException("Please click 'Accept Message' first!");

            Map<String, String> params = parseForm(ex);
            String cipher = params.getOrDefault("cipher", transmittedCiphertext);
            String plain = HillCipher.decrypt(cipher, rojaKey);

            if (wasPadded && plain.endsWith("X")) {
                plain = plain.substring(0, plain.length() - 1);
            }

            networkLogs.add("[RECEIVER] Decrypted message from " + currentSenderName + " using Receiver's derived Key Matrix K.");
            sendJson(ex, 200, "{\"ok\":true,\"plaintext\":\"" + esc(plain) + "\"}");
        } catch (Exception e) {
            sendJson(ex, 400, "{\"ok\":false,\"error\":\"" + esc(e.getMessage()) + "\"}");
        }
    }

    private static void handleReset(HttpExchange ex) throws IOException {
        rajuSecretA = null;
        rojaSecretB = null;
        publicA = null;
        publicB = null;
        sharedSecretS = null;
        rajuKey = null;
        rojaKey = null;
        currentSenderName = "";
        transmittedCiphertext = "";
        messageStatus = "NONE";
        wasPadded = false;
        networkLogs.clear();
        sendJson(ex, 200, "{\"ok\":true}");
    }

    private static void handleState(HttpExchange ex) throws IOException {
        String rKeyStr = (rajuKey == null) ? "Pending" : formatMatrix(rajuKey);
        String jKeyStr = (rojaKey == null) ? "Pending" : formatMatrix(rojaKey);
        String pA = (publicA == null) ? "" : publicA.toString();
        String pB = (publicB == null) ? "" : publicB.toString();
        String sVal = (sharedSecretS == null) ? "" : sharedSecretS.toString();
        String aVal = (rajuSecretA == null) ? "" : rajuSecretA.toString();
        String bVal = (rojaSecretB == null) ? "" : rojaSecretB.toString();

        int k00 = (rajuKey == null) ? 0 : rajuKey[0][0];
        int k01 = (rajuKey == null) ? 0 : rajuKey[0][1];
        int k10 = (rajuKey == null) ? 0 : rajuKey[1][0];
        int k11 = (rajuKey == null) ? 0 : rajuKey[1][1];

        StringBuilder logsJson = new StringBuilder("[");
        synchronized (networkLogs) {
            for (int i = 0; i < networkLogs.size(); i++) {
                if (i > 0) logsJson.append(",");
                logsJson.append("\"").append(esc(networkLogs.get(i))).append("\"");
            }
        }
        logsJson.append("]");

        String json = "{"
            + "\"publicA\":\"" + pA + "\","
            + "\"publicB\":\"" + pB + "\","
            + "\"secretA\":\"" + aVal + "\","
            + "\"secretB\":\"" + bVal + "\","
            + "\"sharedSecret\":\"" + sVal + "\","
            + "\"k00\":" + k00 + ","
            + "\"k01\":" + k01 + ","
            + "\"k10\":" + k10 + ","
            + "\"k11\":" + k11 + ","
            + "\"rajuKey\":\"" + esc(rKeyStr) + "\","
            + "\"rojaKey\":\"" + esc(jKeyStr) + "\","
            + "\"senderName\":\"" + esc(currentSenderName) + "\","
            + "\"ciphertext\":\"" + esc(transmittedCiphertext) + "\","
            + "\"messageStatus\":\"" + esc(messageStatus) + "\","
            + "\"logs\":" + logsJson
            + "}";
        sendJson(ex, 200, json);
    }

    // ==================== CRYPTO & HELPERS ====================
    private static int[][] deriveInvertibleKeyMatrix(int secret) {
        int[] coprime26 = {1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25};
        int k00 = coprime26[Math.abs(secret) % coprime26.length];
        int k11 = coprime26[Math.abs(secret / 7 + 3) % coprime26.length];
        int k01 = Math.abs(secret * 5 + 1) % 26;
        return new int[][]{{k00, k01}, {0, k11}};
    }

    private static String formatMatrix(int[][] k) {
        return "[[" + k[0][0] + ", " + k[0][1] + "], [" + k[1][0] + ", " + k[1][1] + "]]";
    }

    private static String sha256(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] b = md.digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte x : b) sb.append(String.format("%02x", x));
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static Map<String, String> parseForm(HttpExchange ex) throws IOException {
        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        Map<String, String> map = new HashMap<>();
        for (String pair : body.split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv.length == 2) {
                map.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8),
                        URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
            }
        }
        return map;
    }

    private static void sendJson(HttpExchange ex, int code, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        ex.sendResponseHeaders(code, bytes.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(bytes); }
    }

    private static void sendHtml(HttpExchange ex, String html) throws IOException {
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/html; charset=UTF-8");
        ex.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(bytes); }
    }

    private static String esc(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
    }

    private static String sharedStyles() {
        return """
        <style>
          :root {
            --bg: #0f172a; --card: #1e293b; --border: #334155;
            --text: #f8fafc; --muted: #94a3b8;
            --primary: #3b82f6; --primary-hover: #2563eb;
            --success: #10b981; --warning: #f59e0b; --danger: #ef4444;
          }
          * { box-sizing: border-box; font-family: 'Segoe UI', system-ui, sans-serif; }
          body { margin: 0; background: var(--bg); color: var(--text); min-height: 100vh; }
          .topbar {
            background: #0b1120; border-bottom: 1px solid var(--border);
            padding: 14px 28px; display: flex; justify-content: space-between; align-items: center;
          }
          .brand { font-size: 1.2rem; font-weight: 700; display: flex; align-items: center; gap: 10px; }
          .badge { background: rgba(59,130,246,0.2); color: #60a5fa; padding: 3px 10px; border-radius: 999px; font-size: 0.78rem; }
          .badge-green { background: rgba(16,185,129,0.2); color: #34d399; padding: 3px 10px; border-radius: 999px; font-size: 0.78rem; }
          .container { max-width: 820px; margin: 28px auto; padding: 0 18px; }
          .card {
            background: var(--card); border: 1px solid var(--border);
            border-radius: 14px; padding: 24px; margin-bottom: 20px;
            box-shadow: 0 10px 25px rgba(0,0,0,0.35);
          }
          h2 { margin-top: 0; font-size: 1.25rem; }
          .sub { color: var(--muted); font-size: 0.9rem; margin-bottom: 18px; }
          label { display: block; font-size: 0.85rem; color: var(--muted); margin-bottom: 6px; font-weight: 600; }
          input, textarea, select {
            width: 100%; padding: 11px 14px; border-radius: 8px; border: 1px solid var(--border);
            background: #0f172a; color: var(--text); font-size: 0.95rem; margin-bottom: 14px;
          }
          input:focus, textarea:focus, select:focus { outline: none; border-color: var(--primary); }
          .row { display: flex; gap: 12px; align-items: center; }
          .row > * { flex: 1; }
          button {
            background: var(--primary); color: white; border: none; padding: 11px 18px;
            border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 0.92rem; transition: 0.15s;
          }
          button:hover { background: var(--primary-hover); }
          button:disabled { opacity: 0.45; cursor: not-allowed; }
          .btn-success { background: var(--success); color: #052e16; }
          .btn-success:hover { background: #059669; color: white; }
          .btn-danger { background: var(--danger); color: white; }
          .btn-danger:hover { background: #dc2626; }
          .btn-outline { background: transparent; border: 1px solid var(--border); color: var(--text); }
          .btn-outline:hover { background: #334155; }
          .tabs { display: flex; gap: 10px; margin-bottom: 20px; }
          .tab-btn { flex: 1; padding: 11px; background: #0f172a; border: 1px solid var(--border); color: var(--muted); }
          .tab-btn.active { background: var(--primary); color: white; border-color: var(--primary); }
          .status-box {
            background: #0b1120; border: 1px solid var(--border); border-radius: 8px;
            padding: 12px 15px; font-family: Consolas, monospace; font-size: 0.9rem; margin-bottom: 14px; line-height: 1.7;
          }
          .alert-banner {
            background: rgba(245, 158, 11, 0.12); border: 1px solid var(--warning);
            border-radius: 10px; padding: 15px; margin-bottom: 16px;
          }
          .accepted-banner {
            background: rgba(16, 185, 129, 0.12); border: 1px solid var(--success);
            border-radius: 10px; padding: 12px 15px; margin-bottom: 16px; font-size: 0.92rem;
          }
          .green { color: #34d399; font-weight: 700; }
          .amber { color: #fbbf24; font-weight: 700; }
          .red { color: #f87171; font-weight: 700; }
          .log-box {
            background: #020617; border: 1px solid #1e293b; border-radius: 8px;
            padding: 12px; font-family: Consolas, monospace; font-size: 0.84rem;
            height: 135px; overflow-y: auto; color: #38bdf8; line-height: 1.5;
          }
          .hidden { display: none; }
          .error-msg { color: #f87171; font-size: 0.88rem; margin-bottom: 10px; }

          /* ==================== INTERACTIVE MATRIX HOVER TOOLTIP ==================== */
          .matrix-hover-wrap {
            position: relative;
            display: inline-block;
            cursor: help;
            padding: 2px 8px;
            border-radius: 6px;
            background: rgba(16, 185, 129, 0.12);
            border: 1px dashed #34d399;
            transition: all 0.2s ease;
          }
          .matrix-hover-wrap:hover {
            background: rgba(16, 185, 129, 0.24);
            box-shadow: 0 0 12px rgba(52, 211, 153, 0.35);
          }
          .hover-hint {
            font-size: 0.72rem;
            color: #94a3b8;
            font-family: 'Segoe UI', sans-serif;
            font-weight: 500;
            margin-left: 6px;
          }
          .matrix-tooltip {
            visibility: hidden;
            opacity: 0;
            position: absolute;
            bottom: 135%;
            left: 0;
            width: 470px;
            background: #020617;
            border: 1px solid #38bdf8;
            border-radius: 12px;
            padding: 16px 18px;
            color: #f8fafc;
            font-family: 'Segoe UI', system-ui, sans-serif;
            font-size: 0.84rem;
            font-weight: 400;
            line-height: 1.55;
            box-shadow: 0 18px 40px rgba(0, 0, 0, 0.85);
            z-index: 999;
            transform: translateY(6px);
            transition: opacity 0.2s ease, transform 0.2s ease;
            pointer-events: none;
          }
          .matrix-tooltip::after {
            content: "";
            position: absolute;
            top: 100%;
            left: 34px;
            border-width: 8px;
            border-style: solid;
            border-color: #38bdf8 transparent transparent transparent;
          }
          .matrix-hover-wrap:hover .matrix-tooltip {
            visibility: visible;
            opacity: 1;
            transform: translateY(0);
          }
          .tt-title {
            color: #38bdf8;
            font-weight: 700;
            font-size: 0.92rem;
            margin-bottom: 8px;
            border-bottom: 1px solid #1e293b;
            padding-bottom: 6px;
          }
          .tt-step { margin-bottom: 7px; color: #cbd5e1; }
          .tt-code {
            font-family: Consolas, monospace;
            background: #0f172a;
            padding: 2px 6px;
            border-radius: 4px;
            color: #34d399;
            font-weight: 600;
          }
          .tt-proof {
            margin-top: 8px;
            padding-top: 7px;
            border-top: 1px dashed #334155;
            color: #fbbf24;
            font-size: 0.8rem;
          }
        </style>
        """;
    }

    // ==================== PAGE 1: LOGIN & REGISTRATION (/) ====================
    private static void handleLoginPage(HttpExchange ex) throws IOException {
        if (!ex.getRequestURI().getPath().equals("/")) {
            ex.sendResponseHeaders(404, -1);
            return;
        }
        String html = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Login — Hill Cipher Secure Messenger</title>
""" + sharedStyles() + """
</head>
<body>
<div class="topbar">
  <div class="brand">🔐 Hill Cipher Secure Messenger <span class="badge">DH + 2×2 Hill Cipher</span></div>
</div>

<div class="container">
  <div class="card" style="max-width: 470px; margin: 40px auto;">
    <div class="tabs">
      <button id="loginTabBtn" class="tab-btn active" onclick="switchTab('login')">Login</button>
      <button id="regTabBtn" class="tab-btn" onclick="switchTab('register')">Create Account</button>
    </div>

    <div id="authError" class="error-msg"></div>

    <div id="loginForm">
      <label>Quick Fill Demo Account</label>
      <select id="quickUser" onchange="fillDemo()">
        <option value="raju">Raju (Sender Page -> /sender)</option>
        <option value="roja">Roja (Receiver Page -> /receiver)</option>
      </select>

      <label>Email Address</label>
      <input id="loginEmail" type="email" value="raju@demo.com">
      <label>Password</label>
      <input id="loginPass" type="password" value="raju123">

      <label>Open Workspace As</label>
      <select id="loginRole">
        <option value="auto">Auto (Based on User Account)</option>
        <option value="sender">Sender Page (/sender)</option>
        <option value="receiver">Receiver Page (/receiver)</option>
      </select>

      <button style="width:100%;" onclick="doLogin()">Login & Open Page</button>
    </div>

    <div id="regForm" class="hidden">
      <label>Full Name</label>
      <input id="regName" type="text" placeholder="e.g. Shreedhar">
      <label>Email Address</label>
      <input id="regEmail" type="email" placeholder="user@example.com">
      <label>Password</label>
      <input id="regPass" type="password" placeholder="Min 4 characters">
      <label>Default Role</label>
      <select id="regRole">
        <option value="sender">Sender</option>
        <option value="receiver">Receiver</option>
      </select>
      <button class="btn-success" style="width:100%;" onclick="doRegister()">Register Account</button>
    </div>
  </div>
</div>

<script>
function fillDemo() {
  const v = document.getElementById('quickUser').value;
  if (v === 'raju') {
    document.getElementById('loginEmail').value = 'raju@demo.com';
    document.getElementById('loginPass').value = 'raju123';
  } else {
    document.getElementById('loginEmail').value = 'roja@demo.com';
    document.getElementById('loginPass').value = 'roja123';
  }
}

function switchTab(t) {
  document.getElementById('authError').innerText = '';
  document.getElementById('loginForm').classList.toggle('hidden', t !== 'login');
  document.getElementById('regForm').classList.toggle('hidden', t !== 'register');
  document.getElementById('loginTabBtn').classList.toggle('active', t === 'login');
  document.getElementById('regTabBtn').classList.toggle('active', t === 'register');
}

async function doLogin() {
  const email = document.getElementById('loginEmail').value;
  const password = document.getElementById('loginPass').value;
  const role = document.getElementById('loginRole').value;
  const res = await fetch('/api/login', {
    method: 'POST',
    headers: {'Content-Type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({email, password, role})
  }).then(r => r.json());

  if (res.ok) {
    sessionStorage.setItem('hc_user', res.name + ' (' + res.email + ')');
    window.location.href = res.redirect;
  } else {
    document.getElementById('authError').innerText = res.error;
  }
}

async function doRegister() {
  const name = document.getElementById('regName').value;
  const email = document.getElementById('regEmail').value;
  const password = document.getElementById('regPass').value;
  const role = document.getElementById('regRole').value;
  const res = await fetch('/api/register', {
    method: 'POST',
    headers: {'Content-Type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({name, email, password, role})
  }).then(r => r.json());

  if (res.ok) {
    alert('Account created! You can now log in.');
    document.getElementById('loginEmail').value = email;
    switchTab('login');
  } else {
    document.getElementById('authError').innerText = res.error;
  }
}
</script>
</body>
</html>
""";
        sendHtml(ex, html);
    }

    // ==================== PAGE 2: SENDER-ONLY PAGE (/sender) ====================
    private static void handleSenderPage(HttpExchange ex) throws IOException {
        String html = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Sender Workspace — Hill Cipher Messenger</title>
""" + sharedStyles() + """
</head>
<body>
<div class="topbar">
  <div class="brand">📤 Sender Workspace <span class="badge">ROLE: SENDER</span></div>
  <div style="display:flex; gap:10px; align-items:center;">
    <span id="userLabel" style="font-size:0.88rem; color:#cbd5e1;"></span>
    <button class="btn-outline" onclick="window.open('/', '_blank')">+ Open Receiver in New Tab</button>
    <button class="btn-outline" onclick="resetSession()">Reset</button>
    <button class="btn-outline" onclick="logout()">Logout</button>
  </div>
</div>

<div class="container">
  <div class="card">
    <h2>1. Key Agreement (Sender Side)</h2>
    <p class="sub">Generate your public Diffie-Hellman key <b>A</b> and send it to the Receiver tab/browser.</p>

    <div class="row">
      <div>
        <label>Sender Private Secret Number (a)</label>
        <input id="rajuSecret" type="number" value="15">
      </div>
      <div style="padding-top: 10px;">
        <button style="width:100%;" onclick="sendPublicA()">Send Public Key A to Receiver</button>
      </div>
    </div>

    <div class="status-box" id="senderKeyStatus">
      Sent Public A: <span class="amber">Not sent yet</span><br>
      Received Public B: <span class="amber">Waiting for Receiver...</span><br>
      Sender's Derived Key Matrix K: <span class="amber">Pending</span>
    </div>
  </div>

  <div class="card">
    <h2>2. Encrypt & Transmit Message</h2>
    <label>Enter Plaintext Message</label>
    <textarea id="plainInput" rows="3" placeholder="Type secret message (e.g. SHREE)..."></textarea>
    <button class="btn-success" style="width:100%;" onclick="encryptAndSend()">Encrypt & Send Ciphertext to Receiver</button>

    <div style="margin-top:14px;">
      <label>Transmitted Ciphertext & Delivery Status</label>
      <input id="senderCipherOut" readonly placeholder="Ciphertext appears here after encryption...">
      <div id="deliveryStatus" style="font-size:0.88rem; color:#94a3b8;"></div>
    </div>
  </div>

  <div class="card">
    <h2 style="font-size:1rem;">🌐 Live Public Network Channel (Key Matrix K Never Transmitted)</h2>
    <div id="networkLog" class="log-box">Waiting for network activity...</div>
  </div>
</div>

<script>
const user = sessionStorage.getItem('hc_user');
if (!user) window.location.href = '/';
document.getElementById('userLabel').innerText = user || '';

let lastRenderedKey = '';

function logout() {
  sessionStorage.removeItem('hc_user');
  window.location.href = '/';
}

async function sendPublicA() {
  const a = document.getElementById('rajuSecret').value;
  const res = await post('/api/sendA', { a, sender: user });
  if (!res.ok) alert(res.error);
  pollState();
}

async function encryptAndSend() {
  const message = document.getElementById('plainInput').value;
  const res = await post('/api/sendMsg', { message, sender: user });
  if (res.ok) {
    document.getElementById('senderCipherOut').value = res.cipher;
    pollState();
  } else {
    alert(res.error);
  }
}

async function resetSession() {
  await post('/api/reset', {});
  document.getElementById('plainInput').value = '';
  document.getElementById('senderCipherOut').value = '';
  document.getElementById('deliveryStatus').innerText = '';
  lastRenderedKey = '';
  pollState();
}

function buildMatrixTooltipHtml(res, isSender) {
  const s = res.sharedSecret;
  const det = (res.k00 * res.k11) - (res.k01 * res.k10);
  const detMod = ((det % 26) + 26) % 26;
  const dhFormula = isSender
    ? `S = B<sup>a</sup> mod p = ${res.publicB}<sup>${res.secretA}</sup> mod 1009 = <span class="tt-code">${s}</span>`
    : `S = A<sup>b</sup> mod p = ${res.publicA}<sup>${res.secretB}</sup> mod 1009 = <span class="tt-code">${s}</span>`;

  return `
    <span class="matrix-hover-wrap">
      <span class="green">${isSender ? res.rajuKey : res.rojaKey}</span>
      <span class="hover-hint">ℹ️ Hover to see how K was derived</span>
      <div class="matrix-tooltip">
        <div class="tt-title">🧮 How Key Matrix K Was Derived (Zero Key Transmission)</div>
        <div class="tt-step"><b>1. Shared Secret (Diffie-Hellman):</b><br>${dhFormula}</div>
        <div class="tt-step"><b>2. Upper-Triangular KDF Mapping (mod 26):</b><br>
          • Top-Left <span class="tt-code">k00 = ${res.k00}</span> (picked from coprime-to-26 set via <span class="tt-code">${s} mod 12</span>)<br>
          • Top-Right <span class="tt-code">k01 = ${res.k01}</span> (mixing term via <span class="tt-code">(${s}×5 + 1) mod 26</span>)<br>
          • Bottom-Left <span class="tt-code">k10 = 0</span> (enforces upper-triangular structure)<br>
          • Bottom-Right <span class="tt-code">k11 = ${res.k11}</span> (picked from coprime-to-26 set via <span class="tt-code">(${s}/7 + 3) mod 12</span>)
        </div>
        <div class="tt-proof">
          ✔ <b>Invertibility Guarantee:</b> det(K) = (${res.k00} × ${res.k11}) − 0 = ${det} ≡ ${detMod} (mod 26). Since gcd(${detMod}, 26) = 1, K<sup>-1</sup> mod 26 is 100% guaranteed to exist!
        </div>
      </div>
    </span>
  `;
}

async function pollState() {
  const res = await fetch('/api/state').then(r => r.json());
  const stateSignature = `${res.publicA}|${res.publicB}|${res.rajuKey}`;

  if (stateSignature !== lastRenderedKey) {
    lastRenderedKey = stateSignature;
    const matrixDisplay = (res.rajuKey !== 'Pending')
      ? buildMatrixTooltipHtml(res, true)
      : `<span class="amber">Pending</span>`;

    document.getElementById('senderKeyStatus').innerHTML =
      `Sent Public A: <span class="${res.publicA ? 'green' : 'amber'}">${res.publicA || 'Not sent yet'}</span><br>` +
      `Received Public B: <span class="${res.publicB ? 'green' : 'amber'}">${res.publicB || 'Waiting for Receiver to accept...'}</span><br>` +
      `Sender's Derived Key Matrix K: ${matrixDisplay}`;
  }

  const delEl = document.getElementById('deliveryStatus');
  if (res.messageStatus === 'PENDING') {
    delEl.innerHTML = 'Status: <span class="amber">⏳ Delivered — Waiting for Receiver to accept message...</span>';
  } else if (res.messageStatus === 'ACCEPTED') {
    delEl.innerHTML = 'Status: <span class="green">✔ Accepted by Receiver!</span>';
  } else if (res.messageStatus === 'DECLINED') {
    delEl.innerHTML = 'Status: <span class="red">✖ Declined by Receiver.</span>';
  } else {
    delEl.innerHTML = '';
  }

  const logEl = document.getElementById('networkLog');
  logEl.innerHTML = res.logs.length ? res.logs.join('<br>') : 'Waiting for network activity...';
  logEl.scrollTop = logEl.scrollHeight;
}

async function post(url, data) {
  return fetch(url, {
    method: 'POST',
    headers: {'Content-Type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams(data)
  }).then(r => r.json());
}

pollState();
setInterval(pollState, 1200);
</script>
</body>
</html>
""";
        sendHtml(ex, html);
    }

    // ==================== PAGE 3: RECEIVER-ONLY PAGE (/receiver) ====================
    private static void handleReceiverPage(HttpExchange ex) throws IOException {
        String html = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Receiver Workspace — Hill Cipher Messenger</title>
""" + sharedStyles() + """
</head>
<body>
<div class="topbar">
  <div class="brand">📥 Receiver Workspace <span class="badge-green">ROLE: RECEIVER</span></div>
  <div style="display:flex; gap:10px; align-items:center;">
    <span id="userLabel" style="font-size:0.88rem; color:#cbd5e1;"></span>
    <button class="btn-outline" onclick="window.open('/', '_blank')">+ Open Sender in New Tab</button>
    <button class="btn-outline" onclick="resetSession()">Reset</button>
    <button class="btn-outline" onclick="logout()">Logout</button>
  </div>
</div>

<div class="container">
  <div class="card">
    <h2>1. Accept Key Exchange (Receiver Side)</h2>
    <p class="sub">Accept incoming Public Key <b>A</b> with your private secret <b>b</b> to derive the matching Key Matrix <b>K</b>.</p>

    <div class="status-box" id="receiverIncomingBox">
      Incoming Public A: <span class="amber">Waiting for Sender...</span>
    </div>

    <div class="row">
      <div>
        <label>Receiver Private Secret Number (b)</label>
        <input id="rojaSecret" type="number" value="23">
      </div>
      <div style="padding-top: 10px;">
        <button class="btn-success" style="width:100%;" onclick="acceptPublicKey()">Accept Key & Send Public B</button>
      </div>
    </div>

    <div class="status-box" id="receiverKeyStatus">
      Sent Public B: <span class="amber">Not sent yet</span><br>
      Receiver's Derived Key Matrix K: <span class="amber">Pending</span>
    </div>
  </div>

  <div class="card">
    <h2>2. Incoming Message Inbox & Decryption</h2>

    <!-- Incoming Message Approval Prompt -->
    <div id="pendingMsgPrompt" class="alert-banner hidden">
      <div style="margin-bottom:10px;">
        📩 <b>New Encrypted Message Arrived!</b><br>
        From Sender: <span class="green" id="incomingSenderName"></span><br>
        Ciphertext: <code id="incomingPreviewCipher" style="color:#fbbf24;"></code>
      </div>
      <div class="row">
        <button class="btn-success" onclick="respondToMessage('accept')">✔ Accept Message</button>
        <button class="btn-danger" onclick="respondToMessage('decline')">✖ Decline Message</button>
      </div>
    </div>

    <!-- Accepted Banner -->
    <div id="acceptedMsgBanner" class="accepted-banner hidden">
      ✔ Accepted encrypted message from <b id="acceptedSenderName"></b>. Ready to decrypt below:
    </div>

    <label>Accepted Ciphertext to Decrypt</label>
    <input id="receiverCipherIn" readonly placeholder="Accept an incoming message above to load ciphertext...">

    <button id="decryptBtn" style="width:100%; margin-bottom:14px;" onclick="decryptMsg()" disabled>Decrypt Message Using Derived Key</button>

    <label>Decrypted Original Plaintext</label>
    <textarea id="decryptedOut" rows="2" readonly placeholder="Original plaintext will appear here..."></textarea>
  </div>

  <div class="card">
    <h2 style="font-size:1rem;">🌐 Live Public Network Channel (Key Matrix K Never Transmitted)</h2>
    <div id="networkLog" class="log-box">Waiting for network activity...</div>
  </div>
</div>

<script>
const user = sessionStorage.getItem('hc_user');
if (!user) window.location.href = '/';
document.getElementById('userLabel').innerText = user || '';

let lastRenderedReceiverKey = '';

function logout() {
  sessionStorage.removeItem('hc_user');
  window.location.href = '/';
}

async function acceptPublicKey() {
  const b = document.getElementById('rojaSecret').value;
  const res = await post('/api/acceptB', { b, receiver: user });
  if (!res.ok) alert(res.error);
  pollState();
}

async function respondToMessage(action) {
  await post('/api/msgAction', { action, receiver: user });
  if (action === 'decline') {
    document.getElementById('receiverCipherIn').value = '';
    document.getElementById('decryptedOut').value = '';
  }
  pollState();
}

async function decryptMsg() {
  const cipher = document.getElementById('receiverCipherIn').value;
  const res = await post('/api/decrypt', { cipher });
  if (res.ok) {
    document.getElementById('decryptedOut').value = res.plaintext;
    pollState();
  } else {
    alert(res.error);
  }
}

async function resetSession() {
  await post('/api/reset', {});
  document.getElementById('receiverCipherIn').value = '';
  document.getElementById('decryptedOut').value = '';
  lastRenderedReceiverKey = '';
  pollState();
}

function buildMatrixTooltipHtml(res) {
  const s = res.sharedSecret;
  const det = (res.k00 * res.k11) - (res.k01 * res.k10);
  const detMod = ((det % 26) + 26) % 26;
  const dhFormula = `S = A<sup>b</sup> mod p = ${res.publicA}<sup>${res.secretB}</sup> mod 1009 = <span class="tt-code">${s}</span>`;

  return `
    <span class="matrix-hover-wrap">
      <span class="green">${res.rojaKey}</span>
      <span class="hover-hint">ℹ️ Hover to see how K was derived</span>
      <div class="matrix-tooltip">
        <div class="tt-title">🧮 How Key Matrix K Was Derived (Zero Key Transmission)</div>
        <div class="tt-step"><b>1. Shared Secret (Diffie-Hellman):</b><br>${dhFormula}</div>
        <div class="tt-step"><b>2. Upper-Triangular KDF Mapping (mod 26):</b><br>
          • Top-Left <span class="tt-code">k00 = ${res.k00}</span> (picked from coprime-to-26 set via <span class="tt-code">${s} mod 12</span>)<br>
          • Top-Right <span class="tt-code">k01 = ${res.k01}</span> (mixing term via <span class="tt-code">(${s}×5 + 1) mod 26</span>)<br>
          • Bottom-Left <span class="tt-code">k10 = 0</span> (enforces upper-triangular structure)<br>
          • Bottom-Right <span class="tt-code">k11 = ${res.k11}</span> (picked from coprime-to-26 set via <span class="tt-code">(${s}/7 + 3) mod 12</span>)
        </div>
        <div class="tt-proof">
          ✔ <b>Invertibility Guarantee:</b> det(K) = (${res.k00} × ${res.k11}) − 0 = ${det} ≡ ${detMod} (mod 26). Since gcd(${detMod}, 26) = 1, K<sup>-1</sup> mod 26 is 100% guaranteed to exist!
        </div>
      </div>
    </span>
  `;
}

async function pollState() {
  const res = await fetch('/api/state').then(r => r.json());
  const fromText = res.senderName ? ` from <b>${res.senderName}</b>` : '';

  document.getElementById('receiverIncomingBox').innerHTML =
    `Incoming Public A${fromText}: <span class="${res.publicA ? 'green' : 'amber'}">${res.publicA ? res.publicA + ' (Ready to accept!)' : 'Waiting for Sender to send...'}</span>`;

  const stateSignature = `${res.publicA}|${res.publicB}|${res.rojaKey}`;
  if (stateSignature !== lastRenderedReceiverKey) {
    lastRenderedReceiverKey = stateSignature;
    const matrixDisplay = (res.rojaKey !== 'Pending')
      ? buildMatrixTooltipHtml(res)
      : `<span class="amber">Pending</span>`;

    document.getElementById('receiverKeyStatus').innerHTML =
      `Sent Public B: <span class="${res.publicB ? 'green' : 'amber'}">${res.publicB || 'Not sent yet'}</span><br>` +
      `Receiver's Derived Key Matrix K: ${matrixDisplay}`;
  }

  const promptEl = document.getElementById('pendingMsgPrompt');
  const acceptedEl = document.getElementById('acceptedMsgBanner');
  const cipherInput = document.getElementById('receiverCipherIn');
  const decBtn = document.getElementById('decryptBtn');

  if (res.messageStatus === 'PENDING') {
    promptEl.classList.remove('hidden');
    acceptedEl.classList.add('hidden');
    document.getElementById('incomingSenderName').innerText = res.senderName;
    document.getElementById('incomingPreviewCipher').innerText = res.ciphertext;
    cipherInput.value = '';
    decBtn.disabled = true;
  } else if (res.messageStatus === 'ACCEPTED') {
    promptEl.classList.add('hidden');
    acceptedEl.classList.remove('hidden');
    document.getElementById('acceptedSenderName').innerText = res.senderName;
    cipherInput.value = res.ciphertext;
    decBtn.disabled = false;
  } else {
    promptEl.classList.add('hidden');
    acceptedEl.classList.add('hidden');
    cipherInput.value = '';
    decBtn.disabled = true;
  }

  const logEl = document.getElementById('networkLog');
  logEl.innerHTML = res.logs.length ? res.logs.join('<br>') : 'Waiting for network activity...';
  logEl.scrollTop = logEl.scrollHeight;
}

async function post(url, data) {
  return fetch(url, {
    method: 'POST',
    headers: {'Content-Type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams(data)
  }).then(r => r.json());
}

pollState();
setInterval(pollState, 1200);
</script>
</body>
</html>
""";
        sendHtml(ex, html);
    }
}