import java.security.MessageDigest;

class Sample {
    void hash() throws Exception {
        // ruleid: ko-baseline.weak-hash
        MessageDigest.getInstance("MD5");
        // ruleid: ko-baseline.weak-hash
        MessageDigest.getInstance("SHA-1");
        // ok: ko-baseline.weak-hash
        MessageDigest.getInstance("SHA-256");
    }

    void login(String user, String password) {
        // ruleid: ko-baseline.secret-in-log
        log.info("login {} {}", user, password);
        // ok: ko-baseline.secret-in-log
        log.info("login {}", user);
    }
}
