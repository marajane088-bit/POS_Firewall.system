import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.*;
import java.awt.Desktop;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.Month;
import java.time.YearMonth;
import java.time.format.DateTimeFormatter;
import java.time.format.TextStyle;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.stream.Collectors;

/**
 * MilkTeaPOS backend.
 *
 * A dependency-free Java HTTP server (built on com.sun.net.httpserver, part
 * of the JDK) that serves the front-end from ./frontend and exposes a small
 * JSON API:
 *
 *   POST /api/login     -> { pin } (PIN or assigned password)
 *                                                -> session token + employee role
 *   POST /api/logout    -> invalidates bearer session
 *   GET  /api/session   -> validates bearer token -> employee name + role
 *   GET  /api/menu      -> drinks, availability, sizes, sugar/ice, add-ons
 *   GET/POST/PUT/PATCH /api/employees             -> manager-only account CRUD/status
 *   POST /api/checkout  -> { items, cash }       -> receipt (requires a
 *                           logged-in cashier; prices computed server-side;
 *                           never trusts client-sent prices)
 *   GET  /api/report?range=today|week|all|custom -> admin-only sales report
 *
 * Multiple cashiers/terminals can use the same server at once - every
 * browser that logs in gets its own session token, requests are handled
 * concurrently by a thread pool, and persistent writes are synchronized.
 *
 * Employee accounts, product availability, and sales are persisted in
 * data/pos_database.json. Sales are also appended to data/sales_log.csv.
 *
 * Run (no build tool needed):
 *   java backend/Server.java
 * Then open http://localhost:8080
 */
public class Server {

    static final int PORT = 8080;
    static final String LOG_FILE = "data/sales_log.csv";
    static final Path DATABASE_FILE = Paths.get("data/pos_database.json");
    static final Path PUBLIC_DIR = Paths.get("frontend");
    static final Object LOG_LOCK = new Object();
    static final Object DATABASE_LOCK = new Object();
    static final int PASSWORD_ITERATIONS = 120_000;
    static final long SESSION_LIFETIME_MILLIS = 30L * 24 * 60 * 60 * 1000;
    static final SecureRandom SECURE_RANDOM = new SecureRandom();
    static Map<String, Object> DATABASE;

    public static void main(String[] args) throws IOException {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : PORT;
        Files.createDirectories(DATABASE_FILE.getParent());
        initializeDatabase();
        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
        server.createContext("/api/login", withCors(Server::handleLogin));
        server.createContext("/api/logout", withCors(Server::handleLogout));
        server.createContext("/api/session", withCors(Server::handleSession));
        server.createContext("/api/menu", withCors(Server::handleMenu));
        server.createContext("/api/employees", withCors(Server::handleEmployees));
        server.createContext("/api/checkout", withCors(Server::handleCheckout));
        server.createContext("/api/report", withCors(Server::handleReport));
        server.createContext("/api/monthly-report", withCors(Server::handleMonthlyReport));
        server.createContext("/", Server::handleStatic);
        server.setExecutor(Executors.newFixedThreadPool(16));
        server.start();
        
        System.out.println("Server running at http://localhost:8080");
        System.out.println("=================================");
        System.out.println("  Boba Bar POS server running");
        System.out.println("  http://localhost:" + port);
        System.out.println("=================================");
        openBrowser(port);
    }

    static HttpHandler withCors(HttpHandler handler) {
        return ex -> {
            String origin = ex.getRequestHeaders().getFirst("Origin");
            String allowedOrigin = System.getenv("POS_ALLOWED_ORIGIN");
            boolean allowed = origin != null && origin.equals(allowedOrigin);
            if (allowed) {
                ex.getResponseHeaders().set("Access-Control-Allow-Origin", origin);
                ex.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
                ex.getResponseHeaders().set("Access-Control-Allow-Headers", "Authorization, Content-Type");
                ex.getResponseHeaders().set("Vary", "Origin");
            }
            if ("OPTIONS".equalsIgnoreCase(ex.getRequestMethod())) {
                ex.sendResponseHeaders(allowed ? 204 : 403, -1);
                ex.close();
                return;
            }
            handler.handle(ex);
        };
    }

    static void openBrowser(int port) {
        String url = "http://localhost:" + port;
        try {
            if (!Desktop.isDesktopSupported()) {
                System.err.println("Desktop browsing is unavailable; open " + url + " manually.");
                return;
            }
            Desktop desktop = Desktop.getDesktop();
            if (!desktop.isSupported(Desktop.Action.BROWSE)) {
                System.err.println("Browser launching is unavailable; open " + url + " manually.");
                return;
            }
            desktop.browse(URI.create(url));
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            System.err.println("Could not open browser at " + url + ": " + e.getMessage());
        }
    }

    // ==================== Cashiers & sessions ====================

    record Session(String employeeId, String username, String name, String role, long expiresAt) {}

    static boolean isAdmin(Session session) {
        return session != null && "ADMIN".equals(session.role());
    }

    // Bearer sessions stay in server memory. The browser keeps its token only
    // for the current page lifetime, so a fresh page load requires a new PIN.
    static final Map<String, Session> SESSIONS = new ConcurrentHashMap<>();

    static void handleLogin(HttpExchange ex) throws IOException {
        if (!ex.getRequestMethod().equals("POST")) { sendError(ex, 405, "Use POST"); return; }

        Object parsed;
        try { parsed = Json.parse(readBody(ex)); }
        catch (Exception e) { sendError(ex, 400, "Malformed JSON body"); return; }
        if (!(parsed instanceof Map)) { sendError(ex, 400, "Enter a valid PIN"); return; }
        Map<?, ?> body = (Map<?, ?>) parsed;
        Map<String, Object> employee = null;
        String credential = stringValue(body.get("pin"));
        if (!credential.isEmpty()) {
            synchronized (DATABASE_LOCK) {
                employee = employees().stream()
                        .filter(Server::isActive)
                        .filter(account -> verifyLoginCredential(credential, account))
                        .findFirst().orElse(null);
            }
        }
        if (employee == null) { sendError(ex, 401, "Invalid PIN"); return; }

        Session session = sessionFor(employee, System.currentTimeMillis() + SESSION_LIFETIME_MILLIS);
        byte[] randomToken = new byte[32];
        SECURE_RANDOM.nextBytes(randomToken);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(randomToken);
        SESSIONS.put(token, session);
        sendJson(ex, 200, Json.obj(
                "token", token,
                "username", session.username(),
                "cashierName", session.name(),
                "role", session.role(),
                "isAdmin", isAdmin(session)));
    }

    static void handleSession(HttpExchange ex) throws IOException {
        if (!ex.getRequestMethod().equals("GET")) { sendError(ex, 405, "Use GET"); return; }
        Session session = authenticate(ex);
        if (session == null) { sendError(ex, 401, "Session is invalid or expired"); return; }
        sendJson(ex, 200, Json.obj(
                "username", session.username(),
                "cashierName", session.name(),
                "role", session.role(),
                "isAdmin", isAdmin(session)));
    }

    static void handleLogout(HttpExchange ex) throws IOException {
        if (!ex.getRequestMethod().equals("POST")) { sendError(ex, 405, "Use POST"); return; }
        Object parsed;
        try { parsed = Json.parse(readBody(ex)); } catch (Exception e) { parsed = Json.obj(); }
        String token = sessionToken(ex);
        if (token == null && parsed instanceof Map) token = stringValue(((Map<?, ?>) parsed).get("token"));
        if (token != null && !token.isBlank()) SESSIONS.remove(token);
        clearSessionCookie(ex);
        sendJson(ex, 200, Json.obj("ok", true));
    }

    static Session authenticate(HttpExchange ex) {
        String token = sessionToken(ex);
        if (token == null || token.isBlank()) return null;
        Session session = SESSIONS.get(token);
        if (session == null) {
            clearSessionCookie(ex);
            return null;
        }
        if (session.expiresAt() <= System.currentTimeMillis()) {
            SESSIONS.remove(token);
            clearSessionCookie(ex);
            return null;
        }
        synchronized (DATABASE_LOCK) {
            Map<String, Object> account = employees().stream()
                    .filter(e -> session.employeeId().equals(stringValue(e.get("id"))))
                    .findFirst().orElse(null);
            if (account == null || !isActive(account)) {
                SESSIONS.remove(token);
                clearSessionCookie(ex);
                return null;
            }
            Session refreshed = sessionFor(account, session.expiresAt());
            SESSIONS.put(token, refreshed);
            return refreshed;
        }
    }

    static String sessionToken(HttpExchange ex) {
        String header = ex.getRequestHeaders().getFirst("Authorization");
        if (header != null && header.startsWith("Bearer ")) return header.substring("Bearer ".length()).trim();
        return null;
    }

    static void clearSessionCookie(HttpExchange ex) {
        String cookie = "pos_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict";
        if (ex instanceof com.sun.net.httpserver.HttpsExchange) cookie += "; Secure";
        ex.getResponseHeaders().add("Set-Cookie", cookie);
    }

    static String stringValue(Object value) { return value == null ? "" : String.valueOf(value); }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> employees() {
        return (List<Map<String, Object>>) DATABASE.computeIfAbsent("employees", k -> new ArrayList<>());
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> availability() {
        return (Map<String, Object>) DATABASE.computeIfAbsent("availability", k -> new LinkedHashMap<>());
    }

    static boolean productAvailable(String id) {
        synchronized (DATABASE_LOCK) {
            return Boolean.TRUE.equals(availability().get(id));
        }
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> storedSales() {
        return (List<Map<String, Object>>) DATABASE.computeIfAbsent("sales", k -> new ArrayList<>());
    }

    static Session sessionFor(Map<String, Object> account, long expiresAt) {
        return new Session(stringValue(account.get("id")), stringValue(account.get("username")),
                stringValue(account.get("fullName")),
                stringValue(account.get("role")), expiresAt);
    }

    static void initializeDatabase() throws IOException {
        synchronized (DATABASE_LOCK) {
            if (Files.exists(DATABASE_FILE)) {
                try {
                    Object parsed = Json.parse(Files.readString(DATABASE_FILE, StandardCharsets.UTF_8));
                    if (!(parsed instanceof Map)) throw new IOException("Database file must contain a JSON object");
                    DATABASE = new LinkedHashMap<>();
                    for (Map.Entry<?, ?> entry : ((Map<?, ?>) parsed).entrySet()) {
                        if (!(entry.getKey() instanceof String)) {
                            throw new IOException("Database keys must be strings");
                        }
                        DATABASE.put((String) entry.getKey(), entry.getValue());
                    }
                } catch (RuntimeException e) {
                    throw new IOException("Could not read " + DATABASE_FILE + ": " + e.getMessage(), e);
                }
            } else {
                DATABASE = Json.obj("employees", new ArrayList<>(), "availability", new LinkedHashMap<>(),
                        "sales", new ArrayList<>());
            }

            if (employees().isEmpty()) {
                String initialPin = System.getenv("POS_INITIAL_ADMIN_PIN");
                if (initialPin == null || !initialPin.matches("[0-9]{4,12}")) {
                    throw new IOException("No employee accounts are configured. Set POS_INITIAL_ADMIN_PIN (4-12 digits) and restart.");
                }
                addSeedEmployee("Manager", "manager", initialPin, initialPin, "ADMIN");
            }
            for (Product product : PRODUCTS) availability().putIfAbsent(product.id(), true);
            if (storedSales().isEmpty() && !Files.exists(DATABASE_FILE)) importLegacySales();
            persistDatabase();
        }
    }

    static void addSeedEmployee(String name, String username, String password, String pin, String role) {
        Map<String, Object> employee = newEmployee(name, username, password, role);
        byte[] pinSalt = new byte[16];
        SECURE_RANDOM.nextBytes(pinSalt);
        employee.put("legacyPinSalt", Base64.getEncoder().encodeToString(pinSalt));
        employee.put("legacyPinHash", hashPassword(pin, pinSalt));
        employees().add(employee);
    }

    static Map<String, Object> newEmployee(String name, String username, String password, String role) {
        byte[] salt = new byte[16];
        SECURE_RANDOM.nextBytes(salt);
        return Json.obj("id", UUID.randomUUID().toString(), "fullName", name, "username", username,
                "salt", Base64.getEncoder().encodeToString(salt),
                "passwordHash", hashPassword(password, salt), "role", role);
    }

    static boolean isActive(Map<String, Object> employee) {
        return !Boolean.FALSE.equals(employee.get("active"));
    }

    static boolean verifyLoginCredential(String credential, Map<String, Object> employee) {
        return verifyStoredCredential(credential, employee, "credentialSalt", "credentialHash")
                || verifyStoredCredential(credential, employee, "pinSalt", "pinHash")
                || verifyStoredCredential(credential, employee, "legacyPinSalt", "legacyPinHash")
                || verifyPassword(credential, employee);
    }

    static boolean verifyStoredCredential(String credential, Map<String, Object> employee,
            String saltKey, String hashKey) {
        if (employee.get(saltKey) == null || employee.get(hashKey) == null) return false;
        try {
            byte[] salt = Base64.getDecoder().decode(stringValue(employee.get(saltKey)));
            byte[] expected = Base64.getDecoder().decode(stringValue(employee.get(hashKey)));
            byte[] actual = Base64.getDecoder().decode(hashPassword(credential, salt));
            return MessageDigest.isEqual(expected, actual);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    static boolean credentialInUse(String credential, Map<String, Object> except) {
        return employees().stream().anyMatch(employee -> employee != except
                && (verifyStoredCredential(credential, employee, "credentialSalt", "credentialHash")
                    || verifyStoredCredential(credential, employee, "pinSalt", "pinHash")
                    || verifyStoredCredential(credential, employee, "legacyPinSalt", "legacyPinHash")
                    || verifyPassword(credential, employee)));
    }

    static boolean validCredential(String credential) {
        return credential.matches("[0-9]{4,12}") || (credential.length() >= 8 && credential.length() <= 128);
    }

    static void setCredential(Map<String, Object> employee, String credential) {
        byte[] salt = new byte[16];
        SECURE_RANDOM.nextBytes(salt);
        employee.remove("credentialSalt");
        employee.remove("credentialHash");
        employee.remove("pinSalt");
        employee.remove("pinHash");
        employee.remove("legacyPinSalt");
        employee.remove("legacyPinHash");
        employee.remove("salt");
        employee.remove("passwordHash");
        employee.put("credentialSalt", Base64.getEncoder().encodeToString(salt));
        employee.put("credentialHash", hashPassword(credential, salt));
    }

    static void invalidateSessions(String employeeId) {
        SESSIONS.entrySet().removeIf(entry -> employeeId.equals(entry.getValue().employeeId()));
    }

    static String hashPassword(String password, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, PASSWORD_ITERATIONS, 256);
            byte[] hash = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            spec.clearPassword();
            return Base64.getEncoder().encodeToString(hash);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Password hashing is unavailable", e);
        }
    }

    static boolean verifyPassword(String password, Map<String, Object> employee) {
        try {
            byte[] salt = Base64.getDecoder().decode(stringValue(employee.get("salt")));
            byte[] expected = Base64.getDecoder().decode(stringValue(employee.get("passwordHash")));
            byte[] actual = Base64.getDecoder().decode(hashPassword(password, salt));
            return MessageDigest.isEqual(expected, actual);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    static void persistDatabase() throws IOException {
        Path temp = DATABASE_FILE.resolveSibling(DATABASE_FILE.getFileName() + ".tmp");
        try {
            Files.writeString(temp, Json.stringify(DATABASE), StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
            try {
                Files.move(temp, DATABASE_FILE, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, DATABASE_FILE, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    static void importLegacySales() throws IOException {
        Path path = Paths.get(LOG_FILE);
        if (!Files.exists(path)) return;
        DateTimeFormatter fmt = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
        for (String line : Files.readAllLines(path, StandardCharsets.UTF_8)) {
            if (line.isBlank()) continue;
            String[] f = line.split(",", -1);
            if (f.length == 10) {
                storedSales().add(saleRecord(LocalDateTime.parse(f[0], fmt), f[1], f[2], f[3], f[4],
                        f[5], f[6], f[7], Integer.parseInt(f[8]), Integer.parseInt(f[9])));
            } else if (f.length == 9) {
                storedSales().add(saleRecord(LocalDateTime.parse(f[0], fmt), f[1], "Unknown", f[2], f[3],
                        f[4], f[5], f[6], Integer.parseInt(f[7]), Integer.parseInt(f[8])));
            }
        }
    }

    // ==================== Menu data ====================

    record Product(String id, String name, int basePrice, String color) {}
    record Size(String id, String label, int delta) {}
    record AddOn(String id, String name, int price) {}

    static final Product[] PRODUCTS = {
        new Product("classic",     "Classic Milk Tea",        60, "#C9A66B"),
        new Product("wintermelon", "Wintermelon Milk Tea",    65, "#A9C08C"),
        new Product("taro",        "Taro Milk Tea",           70, "#8E72AA"),
        new Product("okinawa",     "Okinawa Brown Sugar",     85, "#8B5A2B"),
        new Product("matcha",      "Matcha Latte",            90, "#6E8A55"),
        new Product("chocolate",   "Chocolate Delight",       75, "#6B4226"),
        new Product("strawberry",  "Strawberry Yogurt",       80, "#DD7E97"),
        new Product("hokkaido",    "Hokkaido Royal Milk Tea", 95, "#D9BF83"),
    };

    static final Size[] SIZES = {
        new Size("small",  "Small (16oz)",  -10),
        new Size("medium", "Medium (22oz)", 0),
        new Size("large",  "Large (32oz)",  20),
    };

    static final String[] SUGAR_LEVELS = {"0%", "25%", "50%", "75%", "100%"};
    static final String[] ICE_LEVELS = {"No Ice", "Less Ice", "Normal Ice", "Extra Ice"};

    static final AddOn[] ADDONS = {
        new AddOn("pearls",     "Pearls (Boba)", 10),
        new AddOn("jelly",      "Grass Jelly",   10),
        new AddOn("nata",       "Nata de Coco",  10),
        new AddOn("pudding",    "Pudding",       15),
        new AddOn("redbean",    "Red Bean",      15),
        new AddOn("cheesefoam", "Cheese Foam",   20),
    };

    static Optional<Product> productById(String id) {
        return Arrays.stream(PRODUCTS).filter(p -> p.id().equals(id)).findFirst();
    }
    static Optional<Size> sizeById(String id) {
        return Arrays.stream(SIZES).filter(s -> s.id().equals(id)).findFirst();
    }
    static Optional<AddOn> addOnById(String id) {
        return Arrays.stream(ADDONS).filter(a -> a.id().equals(id)).findFirst();
    }
    static Optional<Product> productByName(String name) {
        return Arrays.stream(PRODUCTS).filter(p -> p.name().equals(name)).findFirst();
    }

    // ==================== /api/menu ====================

    static void handleMenu(HttpExchange ex) throws IOException {
        String method = ex.getRequestMethod();
        if (!method.equals("GET") && !method.equals("PATCH")) { sendError(ex, 405, "Use GET or PATCH"); return; }

        if (method.equals("PATCH")) {
            Session session = authenticate(ex);
            if (!isAdmin(session)) { sendError(ex, session == null ? 401 : 403, "Only an admin can manage availability"); return; }
            Object parsed;
            try { parsed = Json.parse(readBody(ex)); }
            catch (Exception e) { sendError(ex, 400, "Malformed JSON body"); return; }
            if (!(parsed instanceof Map)) { sendError(ex, 400, "Expected product id and availability"); return; }
            Map<?, ?> body = (Map<?, ?>) parsed;
            String id = stringValue(body.get("id"));
            if (productById(id).isEmpty() || !(body.get("available") instanceof Boolean)) {
                sendError(ex, 400, "Invalid product availability update"); return;
            }
            synchronized (DATABASE_LOCK) {
                Object oldValue = availability().get(id);
                boolean hadValue = availability().containsKey(id);
                availability().put(id, body.get("available"));
                try {
                    persistDatabase();
                } catch (IOException e) {
                    if (hadValue) availability().put(id, oldValue);
                    else availability().remove(id);
                    throw e;
                }
            }
            sendJson(ex, 200, Json.obj("ok", true, "id", id, "available", body.get("available")));
            return;
        }

        List<Object> products = new ArrayList<>();
        for (Product p : PRODUCTS) {
            products.add(Json.obj("id", p.id(), "name", p.name(), "basePrice", p.basePrice(),
                    "color", p.color(), "available", productAvailable(p.id())));
        }
        List<Object> sizes = new ArrayList<>();
        for (Size s : SIZES) {
            sizes.add(Json.obj("id", s.id(), "label", s.label(), "delta", s.delta()));
        }
        List<Object> addons = new ArrayList<>();
        for (AddOn a : ADDONS) {
            addons.add(Json.obj("id", a.id(), "name", a.name(), "price", a.price()));
        }

        Map<String, Object> body = Json.obj(
                "currency", "\u20B1",
                "products", products,
                "sizes", sizes,
                "sugarLevels", Arrays.asList(SUGAR_LEVELS),
                "iceLevels", Arrays.asList(ICE_LEVELS),
                "addons", addons
        );
        sendJson(ex, 200, body);
    }

    static void handleEmployees(HttpExchange ex) throws IOException {
        Session session = authenticate(ex);
        if (!isAdmin(session)) { sendError(ex, session == null ? 401 : 403, "Only an admin can manage employee accounts"); return; }
        String method = ex.getRequestMethod();
        if (method.equals("GET")) {
            synchronized (DATABASE_LOCK) {
                List<Object> result = employees().stream().map(e ->
                        Json.obj("id", e.get("id"), "fullName", e.get("fullName"),
                                "role", e.get("role"), "active", isActive(e))).collect(Collectors.toList());
                sendJson(ex, 200, Json.obj("employees", result));
            }
            return;
        }
        if (method.equals("POST")) {
            Object parsed;
            try { parsed = Json.parse(readBody(ex)); }
            catch (Exception e) { sendError(ex, 400, "Malformed JSON body"); return; }
            if (!(parsed instanceof Map)) { sendError(ex, 400, "Expected employee details"); return; }
            Map<?, ?> body = (Map<?, ?>) parsed;
            String name = stringValue(body.get("fullName")).trim();
            String credential = stringValue(body.get("credential"));
            String role = stringValue(body.get("role")).toUpperCase(Locale.ROOT);
            if (name.isEmpty() || name.length() > 100 || !validCredential(credential)
                    || (!role.equals("ADMIN") && !role.equals("EMPLOYEE"))) {
                sendError(ex, 400, "Enter a full name and a unique 4-12 digit PIN or an 8-128 character password");
                return;
            }
            synchronized (DATABASE_LOCK) {
                if (credentialInUse(credential, null)) {
                    sendError(ex, 409, "That PIN or password is already assigned to an account"); return;
                }
                String id = UUID.randomUUID().toString();
                Map<String, Object> created = Json.obj("id", id, "fullName", name,
                        "username", "employee-" + id.substring(0, 8), "role", role, "active", true);
                setCredential(created, credential);
                employees().add(created);
                try {
                    persistDatabase();
                } catch (IOException e) {
                    employees().remove(created);
                    throw e;
                }
                sendJson(ex, 201, Json.obj("id", created.get("id"), "fullName", name,
                        "role", role, "active", true));
            }
            return;
        }
        if (method.equals("PUT")) {
            Object parsed;
            try { parsed = Json.parse(readBody(ex)); }
            catch (Exception e) { sendError(ex, 400, "Malformed JSON body"); return; }
            if (!(parsed instanceof Map)) { sendError(ex, 400, "Expected employee details"); return; }
            Map<?, ?> body = (Map<?, ?>) parsed;
            String id = stringValue(body.get("id"));
            String name = stringValue(body.get("fullName")).trim();
            String credential = stringValue(body.get("credential"));
            String requestedRole = stringValue(body.get("role"));
            String role = requestedRole.isBlank() ? null : requestedRole.toUpperCase(Locale.ROOT);
            if (name.isEmpty() || name.length() > 100
                    || (!credential.isEmpty() && !validCredential(credential))
                    || (role != null && !role.equals("ADMIN") && !role.equals("EMPLOYEE"))) {
                sendError(ex, 400, "Enter a full name and, if changing credentials, a unique 4-12 digit PIN or an 8-128 character password");
                return;
            }
            synchronized (DATABASE_LOCK) {
                Map<String, Object> target = employees().stream()
                        .filter(e -> id.equals(stringValue(e.get("id")))).findFirst().orElse(null);
                if (target == null) { sendError(ex, 404, "Employee account not found"); return; }
                if (!credential.isEmpty() && credentialInUse(credential, target)) {
                    sendError(ex, 409, "That PIN or password is already assigned to another account"); return;
                }
                String updatedRole = role == null ? stringValue(target.get("role")) : role;
                if (id.equals(session.employeeId()) && !updatedRole.equals("ADMIN")) {
                    sendError(ex, 400, "You cannot remove your own admin role while logged in"); return;
                }
                long adminsAfter = employees().stream()
                        .filter(e -> "ADMIN".equals(roleFor(e, target, updatedRole))).count();
                if (adminsAfter == 0) { sendError(ex, 400, "At least one admin account must remain"); return; }
                Map<String, Object> previous = new LinkedHashMap<>(target);
                target.put("fullName", name);
                target.put("role", updatedRole);
                if (!credential.isEmpty()) setCredential(target, credential);
                try {
                    persistDatabase();
                } catch (IOException e) {
                    target.clear();
                    target.putAll(previous);
                    throw e;
                }
                sendJson(ex, 200, Json.obj("ok", true));
            }
            return;
        }
        if (method.equals("PATCH")) {
            Map<String, String> query = parseQuery(ex.getRequestURI().getQuery());
            String id = query.getOrDefault("id", "");
            Object parsed;
            try { parsed = Json.parse(readBody(ex)); }
            catch (Exception e) { sendError(ex, 400, "Malformed JSON body"); return; }
            if (!(parsed instanceof Map) || !(((Map<?, ?>) parsed).get("active") instanceof Boolean)) {
                sendError(ex, 400, "Expected an active status"); return;
            }
            boolean active = Boolean.TRUE.equals(((Map<?, ?>) parsed).get("active"));
            synchronized (DATABASE_LOCK) {
                Map<String, Object> target = employees().stream()
                        .filter(e -> id.equals(stringValue(e.get("id")))).findFirst().orElse(null);
                if (target == null) { sendError(ex, 404, "Employee account not found"); return; }
                if (!active && id.equals(session.employeeId())) {
                    sendError(ex, 400, "You cannot deactivate your own account"); return;
                }
                if (!active && "ADMIN".equals(target.get("role")) && employees().stream()
                        .filter(e -> "ADMIN".equals(e.get("role")) && isActive(e)).count() <= 1) {
                    sendError(ex, 400, "At least one active Manager account must remain"); return;
                }
                Object previous = target.get("active");
                target.put("active", active);
                try {
                    persistDatabase();
                } catch (IOException e) {
                    if (previous == null) target.remove("active"); else target.put("active", previous);
                    throw e;
                }
                if (!active) invalidateSessions(id);
                sendJson(ex, 200, Json.obj("ok", true, "active", active));
            }
            return;
        }
        if (method.equals("DELETE")) {
            Map<String, String> query = parseQuery(ex.getRequestURI().getQuery());
            String id = query.getOrDefault("id", "");
            synchronized (DATABASE_LOCK) {
                Map<String, Object> target = employees().stream()
                        .filter(e -> id.equals(stringValue(e.get("id")))).findFirst().orElse(null);
                if (target == null) { sendError(ex, 404, "Employee account not found"); return; }
                if (id.equals(session.employeeId())) { sendError(ex, 400, "You cannot delete your own account"); return; }
                if ("ADMIN".equals(target.get("role")) && isActive(target) && employees().stream()
                        .filter(e -> "ADMIN".equals(e.get("role")) && isActive(e)).count() <= 1) {
                    sendError(ex, 400, "At least one active Manager account must remain"); return;
                }
                int index = employees().indexOf(target);
                employees().remove(target);
                try {
                    persistDatabase();
                } catch (IOException e) {
                    employees().add(index, target);
                    throw e;
                }
            }
            sendJson(ex, 200, Json.obj("ok", true));
            return;
        }
        sendError(ex, 405, "Use GET, POST, PUT, or DELETE");
    }

    static String roleFor(Map<String, Object> employee, Map<String, Object> edited, String editedRole) {
        return employee == edited ? editedRole : stringValue(employee.get("role"));
    }

    // ==================== /api/checkout ====================

    static void handleCheckout(HttpExchange ex) throws IOException {
        if (!ex.getRequestMethod().equals("POST")) { sendError(ex, 405, "Use POST"); return; }

        Session session = authenticate(ex);
        if (session == null) { sendError(ex, 401, "Please log in first"); return; }
        String cashierName = session.name();

        Object parsed;
        try {
            parsed = Json.parse(readBody(ex));
        } catch (Exception e) {
            sendError(ex, 400, "Malformed JSON body");
            return;
        }
        if (!(parsed instanceof Map)) { sendError(ex, 400, "Expected a JSON object with an 'items' array"); return; }
        Map<?, ?> body = (Map<?, ?>) parsed;
        Object itemsRaw = body.get("items");
        if (!(itemsRaw instanceof List) || ((List<?>) itemsRaw).isEmpty()) {
            sendError(ex, 400, "Cart is empty");
            return;
        }

        List<Map<String, Object>> lineItems = new ArrayList<>();
        int total = 0;

        for (Object rawItem : (List<?>) itemsRaw) {
            if (!(rawItem instanceof Map)) { sendError(ex, 400, "Malformed cart item"); return; }
            Map<?, ?> item = (Map<?, ?>) rawItem;

            String productId = String.valueOf(item.get("productId"));
            String sizeId = String.valueOf(item.get("sizeId"));
            String sugar = String.valueOf(item.get("sugar"));
            String ice = String.valueOf(item.get("ice"));

            Optional<Product> product = productById(productId);
            Optional<Size> size = sizeById(sizeId);
            if (product.isEmpty()) { sendError(ex, 400, "Unknown drink: " + productId); return; }
            if (!productAvailable(productId)) { sendError(ex, 409, "This drink is not available"); return; }
            if (size.isEmpty()) { sendError(ex, 400, "Unknown size: " + sizeId); return; }
            if (!Arrays.asList(SUGAR_LEVELS).contains(sugar)) { sendError(ex, 400, "Unknown sugar level: " + sugar); return; }
            if (!Arrays.asList(ICE_LEVELS).contains(ice)) { sendError(ex, 400, "Unknown ice level: " + ice); return; }

            List<String> addonNames = new ArrayList<>();
            int addonTotal = 0;
            Object addonIdsRaw = item.get("addonIds");
            if (addonIdsRaw instanceof List) {
                for (Object idObj : (List<?>) addonIdsRaw) {
                    Optional<AddOn> addon = addOnById(String.valueOf(idObj));
                    if (addon.isEmpty()) { sendError(ex, 400, "Unknown add-on: " + idObj); return; }
                    addonNames.add(addon.get().name());
                    addonTotal += addon.get().price();
                }
            }

            int qty;
            try {
                qty = (int) Math.round(Double.parseDouble(String.valueOf(item.get("qty"))));
            } catch (Exception e) { qty = 0; }
            if (qty < 1 || qty > 50) { sendError(ex, 400, "Quantity must be between 1 and 50"); return; }

            int unitPrice = product.get().basePrice() + size.get().delta() + addonTotal;
            int subtotal = unitPrice * qty;
            total += subtotal;

            lineItems.add(Json.obj(
                    "product", product.get().name(),
                    "size", size.get().label(),
                    "sugar", sugar,
                    "ice", ice,
                    "addons", addonNames,
                    "qty", qty,
                    "unitPrice", unitPrice,
                    "subtotal", subtotal
            ));
        }

        String receiptId = "R" + (System.currentTimeMillis() % 100000);
        LocalDateTime now = LocalDateTime.now();

        // Validate payment BEFORE logging anything - an insufficient or
        // missing payment must never create a sales record.
        double cash;
        try {
            cash = Double.parseDouble(String.valueOf(body.get("cash")));
        } catch (Exception e) {
            sendError(ex, 400, "Missing or invalid 'cash' amount");
            return;
        }
        if (cash < total) {
            sendJson(ex, 400, Json.obj("error", "Not enough cash", "total", total));
            return;
        }

        synchronized (DATABASE_LOCK) {
            for (Object rawItem : (List<?>) itemsRaw) {
                String productId = stringValue(((Map<?, ?>) rawItem).get("productId"));
                if (!Boolean.TRUE.equals(availability().get(productId))) {
                    sendError(ex, 409, "This drink is not available");
                    return;
                }
            }
            int salesCountBefore = storedSales().size();
            for (Map<String, Object> item : lineItems) {
                @SuppressWarnings("unchecked")
                List<String> addons = (List<String>) item.get("addons");
                storedSales().add(saleRecord(now, receiptId, cashierName, (String) item.get("product"),
                        (String) item.get("size"), (String) item.get("sugar"), (String) item.get("ice"),
                        addons.isEmpty() ? "-" : String.join("|", addons), (Integer) item.get("qty"),
                        (Integer) item.get("subtotal")));
            }
            try {
                persistDatabase();
            } catch (IOException e) {
                while (storedSales().size() > salesCountBefore) {
                    storedSales().remove(storedSales().size() - 1);
                }
                throw e;
            }
            synchronized (LOG_LOCK) {
                try {
                    appendSalesLog(lineItems, receiptId, cashierName, now);
                } catch (IOException e) {
                    System.err.println("Sale saved to database, but compatibility CSV update failed: " + e.getMessage());
                }
            }
        }

        Map<String, Object> response = Json.obj(
                "receiptId", receiptId,
                "cashierName", cashierName,
                "timestamp", now.format(DateTimeFormatter.ofPattern("MMM d, yyyy h:mm a")),
                "items", lineItems,
                "total", total,
                "cash", cash,
                "change", cash - total
        );
        sendJson(ex, 200, response);
    }

    static void appendSalesLog(List<Map<String, Object>> lineItems, String receiptId, String cashierName, LocalDateTime ts) throws IOException {
        String tsStr = ts.format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
        try (BufferedWriter w = new BufferedWriter(new FileWriter(LOG_FILE, true))) {
            for (Map<String, Object> item : lineItems) {
                @SuppressWarnings("unchecked")
                List<String> addons = (List<String>) item.get("addons");
                String addonsField = addons.isEmpty() ? "-" : String.join("|", addons).replace(",", ";");
                String line = String.join(",",
                        tsStr,
                        receiptId,
                        csvSafe(cashierName),
                        csvSafe((String) item.get("product")),
                        csvSafe((String) item.get("size")),
                        csvSafe((String) item.get("sugar")),
                        csvSafe((String) item.get("ice")),
                        addonsField,
                        String.valueOf(item.get("qty")),
                        String.valueOf(item.get("subtotal")));
                w.write(line);
                w.newLine();
            }
        }
    }

    static Map<String, Object> saleRecord(LocalDateTime ts, String receiptId, String cashier, String product,
                                         String size, String sugar, String ice, String addons, int qty, int subtotal) {
        return Json.obj("timestamp", ts.format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")),
                "receiptId", receiptId, "cashier", cashier, "product", product, "size", size,
                "sugar", sugar, "ice", ice, "addons", addons, "qty", qty, "subtotal", subtotal);
    }

    static String csvSafe(String s) { return s.replace(",", ";"); }

    // ==================== /api/report ====================

    record Sale(LocalDateTime ts, String receiptId, String cashier, String product, String size,
                String sugar, String ice, List<String> addOns, int qty, int subtotal) {}

    static List<Sale> loadSales() {
        List<Sale> sales = new ArrayList<>();
        DateTimeFormatter fmt = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
        synchronized (DATABASE_LOCK) {
            for (Map<String, Object> record : storedSales()) {
                String addonField = stringValue(record.get("addons"));
                List<String> addons = addonField.isEmpty() || addonField.equals("-")
                        ? List.of() : Arrays.asList(addonField.split("\\|"));
                sales.add(new Sale(LocalDateTime.parse(stringValue(record.get("timestamp")), fmt),
                        stringValue(record.get("receiptId")), stringValue(record.get("cashier")),
                        stringValue(record.get("product")), stringValue(record.get("size")),
                        stringValue(record.get("sugar")), stringValue(record.get("ice")), addons,
                        ((Number) record.get("qty")).intValue(), ((Number) record.get("subtotal")).intValue()));
            }
        }
        return sales;
    }

    static void handleMonthlyReport(HttpExchange ex) throws IOException {
        if (!ex.getRequestMethod().equals("GET")) { sendError(ex, 405, "Use GET"); return; }
        Session session = authenticate(ex);
        if (!isAdmin(session)) {
            sendError(ex, session == null ? 401 : 403, "Only a Manager can view the monthly sales report");
            return;
        }

        Map<String, String> query = parseQuery(ex.getRequestURI().getQuery());
        int currentYear = LocalDate.now().getYear();
        int currentMonth = LocalDate.now().getMonthValue();
        int year;
        int month;
        try {
            year = Integer.parseInt(query.getOrDefault("year", String.valueOf(currentYear)));
            month = Integer.parseInt(query.getOrDefault("month", String.valueOf(currentMonth)));
            if (year < 1 || year > 9999 || month < 1 || month > 12) throw new NumberFormatException();
        } catch (NumberFormatException e) {
            sendError(ex, 400, "Choose a valid year and month");
            return;
        }

        List<Sale> sales = loadSales();
        Map<YearMonth, int[]> totalsByMonth = new HashMap<>(); // revenue, product quantities
        Map<YearMonth, Set<String>> receiptsByMonth = new HashMap<>();
        TreeSet<Integer> availableYears = new TreeSet<>(Comparator.reverseOrder());
        availableYears.add(currentYear);
        availableYears.add(year);
        for (Sale sale : sales) {
            YearMonth saleMonth = YearMonth.from(sale.ts());
            availableYears.add(saleMonth.getYear());
            int[] totals = totalsByMonth.computeIfAbsent(saleMonth, ignored -> new int[2]);
            totals[0] += sale.subtotal();
            totals[1] += sale.qty();
            receiptsByMonth.computeIfAbsent(saleMonth, ignored -> new HashSet<>()).add(sale.receiptId());
        }

        List<Object> months = new ArrayList<>();
        for (int monthNumber = 1; monthNumber <= 12; monthNumber++) {
            YearMonth key = YearMonth.of(year, monthNumber);
            int[] totals = totalsByMonth.getOrDefault(key, new int[2]);
            int transactions = receiptsByMonth.getOrDefault(key, Collections.emptySet()).size();
            months.add(Json.obj("month", monthNumber,
                    "monthName", Month.of(monthNumber).getDisplayName(TextStyle.FULL, Locale.ENGLISH),
                    "revenue", totals[0], "transactions", transactions, "productsSold", totals[1]));
        }

        YearMonth selectedKey = YearMonth.of(year, month);
        YearMonth previousKey = selectedKey.minusMonths(1);
        int[] selectedTotals = totalsByMonth.getOrDefault(selectedKey, new int[2]);
        int selectedTransactions = receiptsByMonth.getOrDefault(selectedKey, Collections.emptySet()).size();
        int[] previousTotals = totalsByMonth.getOrDefault(previousKey, new int[2]);
        int previousTransactions = receiptsByMonth.getOrDefault(previousKey, Collections.emptySet()).size();
        Map<String, Object> selected = Json.obj("year", year, "month", month,
                "monthName", Month.of(month).getDisplayName(TextStyle.FULL, Locale.ENGLISH),
                "revenue", selectedTotals[0], "transactions", selectedTransactions,
                "productsSold", selectedTotals[1]);
        Map<String, Object> previous = Json.obj("year", previousKey.getYear(), "month", previousKey.getMonthValue(),
                "monthName", previousKey.getMonth().getDisplayName(TextStyle.FULL, Locale.ENGLISH),
                "revenue", previousTotals[0], "transactions", previousTransactions,
                "productsSold", previousTotals[1]);
        Object revenueChangePercent = previousTotals[0] == 0 ? null
                : ((selectedTotals[0] - previousTotals[0]) * 100.0 / previousTotals[0]);

        sendJson(ex, 200, Json.obj("year", year, "month", month, "months", months,
                "selected", selected, "previous", previous, "revenueChangePercent", revenueChangePercent,
                "years", new ArrayList<>(availableYears), "hasRecordedSales", !sales.isEmpty()));
    }

    static void handleReport(HttpExchange ex) throws IOException {
        if (!ex.getRequestMethod().equals("GET")) { sendError(ex, 405, "Use GET"); return; }
        Session session = authenticate(ex);
        if (session == null) { sendError(ex, 401, "Please log in first"); return; }
        // Sales report is admin-only - a regular employee's session token
        // authenticates fine but isn't allowed to pull shop-wide numbers.
        if (!isAdmin(session)) { sendError(ex, 403, "Only an admin can view the sales report"); return; }

        Map<String, String> query = parseQuery(ex.getRequestURI().getQuery());
        String range = query.getOrDefault("range", "today");
        LocalDate from = null;
        LocalDate to = null;
        if (range.equals("custom")) {
            try {
                from = LocalDate.parse(query.getOrDefault("from", ""));
                to = LocalDate.parse(query.getOrDefault("to", ""));
                if (from.isAfter(to)) throw new IllegalArgumentException("Start date must not be after end date");
            } catch (RuntimeException e) {
                sendError(ex, 400, "Choose a valid start and end date (start must not be after end)");
                return;
            }
        } else if (!Set.of("today", "week", "all").contains(range)) {
            sendError(ex, 400, "Unknown report range");
            return;
        }
        List<Sale> sales = filterByRange(loadSales(), range, from, to);

        if (sales.isEmpty()) {
            sendJson(ex, 200, Json.obj("empty", true, "range", range));
            return;
        }

        int totalRevenue = sales.stream().mapToInt(Sale::subtotal).sum();
        int totalCups = sales.stream().mapToInt(Sale::qty).sum();
        long totalOrders = sales.stream().map(Sale::receiptId).distinct().count();
        double avgOrder = totalRevenue / (double) totalOrders;

        Map<String, Integer> qtyByProduct = new LinkedHashMap<>();
        for (Sale s : sales) qtyByProduct.merge(s.product(), s.qty(), Integer::sum);
        List<Map.Entry<String, Integer>> ranked = new ArrayList<>(qtyByProduct.entrySet());
        ranked.sort((a, b) -> b.getValue() - a.getValue());

        List<Object> bestSellers = new ArrayList<>();
        int max = ranked.get(0).getValue();
        for (int i = 0; i < Math.min(5, ranked.size()); i++) {
            var e = ranked.get(i);
            String color = productByName(e.getKey()).map(Product::color).orElse("#9C6B30");
            bestSellers.add(Json.obj("product", e.getKey(), "qty", e.getValue(), "color", color));
        }

        Map<String, Integer> addOnCount = new LinkedHashMap<>();
        for (Sale s : sales) for (String a : s.addOns()) addOnCount.merge(a, s.qty(), Integer::sum);
        String topAddOn = addOnCount.isEmpty() ? null :
                addOnCount.entrySet().stream().max(Map.Entry.comparingByValue()).get().getKey();

        Map<Integer, Integer> byHour = new HashMap<>();
        for (Sale s : sales) byHour.merge(s.ts().getHour(), s.qty(), Integer::sum);
        int peakHour = byHour.entrySet().stream().max(Map.Entry.comparingByValue()).get().getKey();

        // Per-cashier breakdown - each terminal's logged-in cashier is
        // attached to every sale, so this shows who rang up what.
        Map<String, int[]> byCashierRaw = new LinkedHashMap<>(); // name -> [cups, revenue]
        for (Sale s : sales) {
            int[] acc = byCashierRaw.computeIfAbsent(s.cashier(), k -> new int[2]);
            acc[0] += s.qty();
            acc[1] += s.subtotal();
        }
        List<Object> byCashier = new ArrayList<>();
        byCashierRaw.entrySet().stream()
                .sorted((a, b) -> b.getValue()[1] - a.getValue()[1])
                .forEach(e -> byCashier.add(Json.obj(
                        "name", e.getKey(), "cups", e.getValue()[0], "revenue", e.getValue()[1])));

        Map<String, Object> mood = moodFor(totalRevenue);

        Map<String, Object> body = Json.obj(
                "empty", false,
                "range", range,
                "orders", totalOrders,
                "cups", totalCups,
                "revenue", totalRevenue,
                "avgOrder", avgOrder,
                "bestSellers", bestSellers,
                "topAddon", topAddOn,
                "rushHour", formatHourRange(peakHour),
                "byCashier", byCashier,
                "mood", mood
        );
        sendJson(ex, 200, body);
    }

    static List<Sale> filterByRange(List<Sale> sales, String range, LocalDate from, LocalDate to) {
        if ("all".equals(range)) return sales;
        if ("custom".equals(range)) {
            return sales.stream().filter(s -> !s.ts().toLocalDate().isBefore(from)
                    && !s.ts().toLocalDate().isAfter(to)).collect(Collectors.toList());
        }
        LocalDate today = LocalDate.now();
        if ("week".equals(range)) {
            LocalDate weekStart = today.minusDays(6); // rolling 7-day window including today
            return sales.stream().filter(s -> !s.ts().toLocalDate().isBefore(weekStart)).collect(Collectors.toList());
        }
        // default: "today"
        return sales.stream().filter(s -> s.ts().toLocalDate().equals(today)).collect(Collectors.toList());
    }

    static Map<String, String> parseQuery(String query) {
        Map<String, String> params = new HashMap<>();
        if (query == null || query.isBlank()) return params;
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq < 0) continue;
            String key = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
            String value = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
            params.put(key, value);
        }
        return params;
    }

    static String formatHour(int hour24) {
        int h = hour24 % 12 == 0 ? 12 : hour24 % 12;
        String ampm = hour24 < 12 ? "AM" : "PM";
        return h + ":00 " + ampm;
    }
    static String formatHourRange(int hour) {
        return formatHour(hour) + " \u2013 " + formatHour((hour + 1) % 24);
    }
    static Map<String, Object> moodFor(int revenue) {
        if (revenue >= 5000) return Json.obj("cls", "mood-hot", "text", "\uD83D\uDD25 Booming boba business \u2014 the counter's on fire today.");
        if (revenue >= 2000) return Json.obj("cls", "mood-steady", "text", "\u2615 Steady brew \u2014 solid, consistent sales.");
        if (revenue >= 500) return Json.obj("cls", "mood-slow", "text", "\uD83C\uDF31 Slow and steady \u2014 a few cups short of a good day.");
        return Json.obj("cls", "mood-quiet", "text", "\uD83E\uDDCA Quiet day \u2014 maybe it's time for a promo.");
    }

    // ==================== Static file serving ====================

    static void handleStatic(HttpExchange ex) throws IOException {
        if (!ex.getRequestMethod().equals("GET")) { sendError(ex, 405, "Use GET"); return; }

        String requestPath = URLDecoder.decode(ex.getRequestURI().getPath(), StandardCharsets.UTF_8);
        if (requestPath.equals("/")) requestPath = "/index.html";

        Path resolved = PUBLIC_DIR.resolve("." + requestPath).normalize();
        if (!resolved.startsWith(PUBLIC_DIR) || !Files.exists(resolved) || Files.isDirectory(resolved)) {
            // SPA fallback for unknown paths without a file extension; otherwise 404
            if (!requestPath.contains(".")) {
                resolved = PUBLIC_DIR.resolve("index.html");
            } else {
                sendError(ex, 404, "Not found");
                return;
            }
        }

        byte[] bytes = Files.readAllBytes(resolved);
        ex.getResponseHeaders().set("Content-Type", contentTypeFor(resolved.toString()) + "; charset=utf-8");
        if (resolved.toString().endsWith(".html")) {
            ex.getResponseHeaders().set("Cache-Control", "no-store");
            // Remove session cookies issued by older builds. The POS now
            // requires a fresh PIN after every page load and never auths by cookie.
            clearSessionCookie(ex);
        }
        ex.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(bytes); }
    }

    static String contentTypeFor(String path) {
        if (path.endsWith(".html")) return "text/html";
        if (path.endsWith(".css")) return "text/css";
        if (path.endsWith(".js")) return "application/javascript";
        if (path.endsWith(".json")) return "application/json";
        if (path.endsWith(".svg")) return "image/svg+xml";
        return "application/octet-stream";
    }

    // ==================== HTTP helpers ====================

    static String readBody(HttpExchange ex) throws IOException {
        try (InputStream is = ex.getRequestBody()) {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    static void sendJson(HttpExchange ex, int status, Object body) throws IOException {
        byte[] bytes = Json.stringify(body).getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(bytes); }
    }

    static void sendError(HttpExchange ex, int status, String message) throws IOException {
        sendJson(ex, status, Json.obj("error", message));
    }
}

/**
 * Minimal dependency-free JSON parser + writer, sufficient for this app's
 * fixed data shapes (objects, arrays, strings, numbers, booleans, null).
 */
class Json {

    static Map<String, Object> obj(Object... kv) {
        LinkedHashMap<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
        return m;
    }

    // ---------- Parsing ----------

    static Object parse(String s) {
        Parser p = new Parser(s);
        Object result = p.parseValue();
        p.skipWhitespace();
        if (p.pos != s.length()) throw new RuntimeException("Trailing content in JSON");
        return result;
    }

    private static class Parser {
        final String s;
        int pos = 0;
        Parser(String s) { this.s = s; }

        void skipWhitespace() { while (pos < s.length() && Character.isWhitespace(s.charAt(pos))) pos++; }

        Object parseValue() {
            skipWhitespace();
            if (pos >= s.length()) throw new RuntimeException("Unexpected end of JSON");
            char c = s.charAt(pos);
            if (c == '{') return parseObject();
            if (c == '[') return parseArray();
            if (c == '"') return parseString();
            if (c == 't' || c == 'f') return parseBoolean();
            if (c == 'n') { expect("null"); return null; }
            return parseNumber();
        }

        Map<String, Object> parseObject() {
            expectChar('{');
            LinkedHashMap<String, Object> map = new LinkedHashMap<>();
            skipWhitespace();
            if (peek() == '}') { pos++; return map; }
            while (true) {
                skipWhitespace();
                String key = parseString();
                skipWhitespace();
                expectChar(':');
                Object value = parseValue();
                map.put(key, value);
                skipWhitespace();
                char c = s.charAt(pos);
                if (c == ',') { pos++; continue; }
                if (c == '}') { pos++; break; }
                throw new RuntimeException("Expected ',' or '}' in object");
            }
            return map;
        }

        List<Object> parseArray() {
            expectChar('[');
            List<Object> list = new ArrayList<>();
            skipWhitespace();
            if (peek() == ']') { pos++; return list; }
            while (true) {
                list.add(parseValue());
                skipWhitespace();
                char c = s.charAt(pos);
                if (c == ',') { pos++; continue; }
                if (c == ']') { pos++; break; }
                throw new RuntimeException("Expected ',' or ']' in array");
            }
            return list;
        }

        String parseString() {
            expectChar('"');
            StringBuilder sb = new StringBuilder();
            while (true) {
                if (pos >= s.length()) throw new RuntimeException("Unterminated string");
                char c = s.charAt(pos++);
                if (c == '"') break;
                if (c == '\\') {
                    char esc = s.charAt(pos++);
                    switch (esc) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            String hex = s.substring(pos, pos + 4);
                            sb.append((char) Integer.parseInt(hex, 16));
                            pos += 4;
                            break;
                        default: throw new RuntimeException("Invalid escape: \\" + esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            return sb.toString();
        }

        Boolean parseBoolean() {
            if (s.startsWith("true", pos)) { pos += 4; return Boolean.TRUE; }
            if (s.startsWith("false", pos)) { pos += 5; return Boolean.FALSE; }
            throw new RuntimeException("Invalid literal at " + pos);
        }

        Double parseNumber() {
            int start = pos;
            if (peek() == '-') pos++;
            while (pos < s.length() && (Character.isDigit(s.charAt(pos)) || s.charAt(pos) == '.'
                    || s.charAt(pos) == 'e' || s.charAt(pos) == 'E' || s.charAt(pos) == '+' || s.charAt(pos) == '-')) {
                pos++;
            }
            return Double.parseDouble(s.substring(start, pos));
        }

        char peek() { return s.charAt(pos); }
        void expectChar(char expected) {
            skipWhitespace();
            if (pos >= s.length() || s.charAt(pos) != expected)
                throw new RuntimeException("Expected '" + expected + "' at " + pos);
            pos++;
        }
        void expect(String literal) {
            if (!s.startsWith(literal, pos)) throw new RuntimeException("Expected '" + literal + "' at " + pos);
            pos += literal.length();
        }
    }

    // ---------- Writing ----------

    static String stringify(Object o) {
        StringBuilder sb = new StringBuilder();
        write(o, sb);
        return sb.toString();
    }

    private static void write(Object o, StringBuilder sb) {
        if (o == null) { sb.append("null"); return; }
        if (o instanceof String s) { writeString(s, sb); return; }
        if (o instanceof Number n) { sb.append(n instanceof Double || n instanceof Float ? n.toString() : n.toString()); return; }
        if (o instanceof Boolean b) { sb.append(b.toString()); return; }
        if (o instanceof Map<?, ?> map) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                writeString(String.valueOf(e.getKey()), sb);
                sb.append(':');
                write(e.getValue(), sb);
            }
            sb.append('}');
            return;
        }
        if (o instanceof Collection<?> list) {
            sb.append('[');
            boolean first = true;
            for (Object item : list) {
                if (!first) sb.append(',');
                first = false;
                write(item, sb);
            }
            sb.append(']');
            return;
        }
        if (o instanceof Object[] arr) { write(Arrays.asList(arr), sb); return; }
        // Fallback: treat as string
        writeString(o.toString(), sb);
    }

    private static void writeString(String s, StringBuilder sb) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        sb.append('"');
    }
}

