import java.io.*;
import java.sql.*;
import java.security.MessageDigest;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.util.regex.Pattern;

/**
 * VulnerableDemo
 * 本类用于安全扫描工具（如 semgrep）测试，故意包含多种常见的信息安全漏洞。
 * 仅用于测试/演示目的，请勿在生产环境中使用类似写法。
 */
public class VulnerableDemo {

    // 1. 硬编码密码 / 密钥 (Hardcoded Credentials)
    private static final String DB_PASSWORD = "admin123456";
    private static final String API_SECRET_KEY = "sk_live_51Hh2x9FJabcdxyz1234567890";
    private static final String AES_KEY = "0123456789abcdef"; // 硬编码的加密密钥

    // 2. SQL 注入 (SQL Injection)
    public ResultSet getUserByName(Connection conn, String userName) throws SQLException {
        Statement stmt = conn.createStatement();
        String query = "SELECT * FROM users WHERE name = '" + userName + "'"; // 字符串拼接，存在注入风险
        return stmt.executeQuery(query);
    }

    public int loginCheck(Connection conn, String user, String pass) throws SQLException {
        Statement stmt = conn.createStatement();
        String sql = "SELECT COUNT(*) FROM accounts WHERE username='" + user
                + "' AND password='" + pass + "'";
        ResultSet rs = stmt.executeQuery(sql);
        return rs.next() ? rs.getInt(1) : 0;
    }

    // 3. 命令注入 (Command Injection)
    public void runSystemCommand(String userInput) throws IOException {
        Runtime.getRuntime().exec("ping " + userInput); // 未校验用户输入，直接拼接到系统命令
    }

    public void runWithProcessBuilder(String fileName) throws IOException {
        ProcessBuilder pb = new ProcessBuilder("sh", "-c", "cat " + fileName);
        pb.start();
    }

    // 4. 不安全的反序列化 (Insecure Deserialization)
    public Object unsafeDeserialize(byte[] data) throws IOException, ClassNotFoundException {
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data));
        return ois.readObject(); // 直接反序列化未经校验的数据，可被用于远程代码执行
    }

    // 5. 弱哈希算法 (Weak Cryptographic Hash - MD5)
    public String weakHash(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5"); // MD5 已不安全
        byte[] digest = md.digest(input.getBytes());
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    public String weakHashSHA1(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA1"); // SHA1 同样已弱化
        return new String(md.digest(input.getBytes()));
    }

    // 6. 不安全的加密模式 (Insecure Cryptography - ECB mode)
    public byte[] insecureEncrypt(byte[] data) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(AES_KEY.getBytes(), "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding"); // ECB 模式不安全
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        return cipher.doFinal(data);
    }

    // 7. 不安全的随机数生成 (Insecure Randomness)
    public String generateSessionToken() {
        Random random = new Random(); // 应使用 SecureRandom
        return Long.toHexString(random.nextLong());
    }

    // 8. 路径遍历 (Path Traversal)
    public String readUserFile(String fileName) throws IOException {
        File file = new File("/var/data/uploads/" + fileName); // 未校验 "../" 等路径穿越
        BufferedReader reader = new BufferedReader(new FileReader(file));
        StringBuilder content = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
            content.append(line).append("\n");
        }
        reader.close();
        return content.toString();
    }

    // 9. XXE - 不安全的 XML 解析 (XML External Entity)
    public void parseXmlUnsafely(String xmlFilePath) throws Exception {
        javax.xml.parsers.DocumentBuilderFactory dbf =
                javax.xml.parsers.DocumentBuilderFactory.newInstance();
        // 未禁用外部实体解析，存在 XXE 风险
        javax.xml.parsers.DocumentBuilder db = dbf.newDocumentBuilder();
        db.parse(new File(xmlFilePath));
    }

    // 10. 日志记录敏感信息 (Sensitive Data Logging)
    public void loginAttempt(String username, String password) {
        System.out.println("User login attempt: username=" + username + ", password=" + password);
        // 直接将密码打印到日志，敏感信息泄露
    }

    // 11. 不安全的正则表达式（潜在 ReDoS）
    public boolean validateInput(String input) {
        Pattern p = Pattern.compile("^(a+)+$"); // 灾难性回溯风险
        return p.matcher(input).matches();
    }

    // 12. 信任边界问题：直接使用用户输入拼接 HTML（潜在 XSS，若用于 Web 场景）
    public String buildHtmlResponse(String userComment) {
        return "<div class='comment'>" + userComment + "</div>"; // 未做 HTML 转义
    }

    // 13. 空密码校验 / 弱校验逻辑
    public boolean isAuthorized(String token) {
        if (token == null) {
            return false;
        }
        return true; // 任何非空 token 都视为授权，逻辑缺陷
    }

    public static void main(String[] args) throws Exception {
        VulnerableDemo demo = new VulnerableDemo();
        System.out.println("DB password (debug): " + DB_PASSWORD);
        demo.loginAttempt("alice", "mysecretpassword");
        System.out.println(demo.generateSessionToken());
    }
}
