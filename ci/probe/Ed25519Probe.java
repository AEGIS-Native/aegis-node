// CLO 2026-12-11 (ATLAS hand-off, Android -107 SIGNING_KEY): names the exact call that throws on a given Android image.
// Run with app_process as the shell user. Diagnostic only: no product code, no secret, nothing kept.
import java.security.*;
import java.security.spec.*;
import java.util.*;

public final class Ed25519Probe {
    static void line(String s) { System.out.println("PROBE " + s); System.out.flush(); }
    static String why(Throwable t) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; t != null && i < 5; t = t.getCause(), i++) b.append(i == 0 ? "" : " <- ").append(t.getClass().getName()).append(": ").append(String.valueOf(t.getMessage()).replace('\n', ' '));
        return b.toString();
    }
    interface Step { Object run() throws Throwable; }
    static Object step(String name, Step s) {
        line("TRY  " + name);
        try { Object r = s.run(); line("OK   " + name + (r == null ? "" : " = " + r)); return r; }
        catch (Throwable t) { line("FAIL " + name + " :: " + why(t)); return null; }
    }
    static String hex(byte[] b, int n) { StringBuilder s = new StringBuilder(); for (int i = 0; i < Math.min(n, b.length); i++) s.append(String.format("%02x", b[i])); return s + (b.length > n ? ".." : "") + "(" + b.length + ")"; }

    public static void main(String[] args) throws Exception {
        line("SDK_INT " + android.os.Build.VERSION.SDK_INT + " release " + android.os.Build.VERSION.RELEASE + " fingerprint " + android.os.Build.FINGERPRINT);
        // A. the software path of AndroidEnrollmentVault.initializeNew, call by call
        final KeyPair[] soft = new KeyPair[1];
        step("A1 KeyPairGenerator.getInstance(Ed25519)", () -> KeyPairGenerator.getInstance("Ed25519").getProvider().getName());
        step("A2 generateKeyPair", () -> { soft[0] = KeyPairGenerator.getInstance("Ed25519").generateKeyPair(); return soft[0].getPublic().getClass().getName(); });
        step("A3 public.encoded (RFC 8410 SPKI, 44 bytes)", () -> hex(soft[0].getPublic().getEncoded(), 12));
        step("A4 private.encoded (PKCS8)", () -> "len " + soft[0].getPrivate().getEncoded().length + " format " + soft[0].getPrivate().getFormat());
        step("A5 KeyFactory.getInstance(Ed25519).generatePrivate(PKCS8)", () -> KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(soft[0].getPrivate().getEncoded())).getAlgorithm());
        final byte[] msg = new byte[32]; new SecureRandom().nextBytes(msg);
        final byte[][] sig = new byte[1][];
        step("A6 Signature.getInstance(Ed25519) sign with software key", () -> { Signature s = Signature.getInstance("Ed25519"); s.initSign(soft[0].getPrivate()); s.update(msg); sig[0] = s.sign(); return s.getProvider().getName() + " len " + sig[0].length; });
        step("A7 Signature verify with software public key", () -> { Signature v = Signature.getInstance("Ed25519"); v.initVerify(soft[0].getPublic()); v.update(msg); return v.verify(sig[0]); });
        step("A8 KeyPairGenerator.getInstance(EdDSA)", () -> KeyPairGenerator.getInstance("EdDSA").getProvider().getName());
        // B. the hardware path, call by call
        step("B0 install AndroidKeyStore provider (app_process has none by default)", () -> {
            if (Security.getProvider("AndroidKeyStore") != null) return "already present";
            Class.forName("android.security.keystore2.AndroidKeyStoreProvider").getMethod("install").invoke(null);
            return Security.getProvider("AndroidKeyStore") != null ? "installed" : "still absent";
        });
        final String alias = "clo.probe.ed25519." + System.nanoTime();
        final KeyStore[] ks = new KeyStore[1];
        step("B1 KeyStore.getInstance(AndroidKeyStore).load", () -> { ks[0] = KeyStore.getInstance("AndroidKeyStore"); ks[0].load(null); return "ok"; });
        step("B2 KeyPairGenerator EC/AndroidKeyStore ed25519 DIGEST_NONE generateKeyPair", () -> {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
            g.initialize(new android.security.keystore.KeyGenParameterSpec.Builder(alias, android.security.keystore.KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("ed25519")).setDigests(android.security.keystore.KeyProperties.DIGEST_NONE).build());
            return g.generateKeyPair().getPublic().getClass().getName();
        });
        final KeyStore.PrivateKeyEntry[] e = new KeyStore.PrivateKeyEntry[1];
        step("B3 getEntry", () -> { e[0] = (KeyStore.PrivateKeyEntry) ks[0].getEntry(alias, null); return e[0].getPrivateKey().getClass().getName(); });
        step("B4 certificate.publicKey.encoded", () -> hex(e[0].getCertificate().getPublicKey().getEncoded(), 12) + " class " + e[0].getCertificate().getPublicKey().getClass().getName());
        final byte[][] hsig = new byte[1][];
        step("B5 Signature.getInstance(Ed25519) sign with keystore key", () -> { Signature s = Signature.getInstance("Ed25519"); s.initSign(e[0].getPrivateKey()); s.update(msg); hsig[0] = s.sign(); return s.getProvider().getName() + " len " + hsig[0].length; });
        step("B6 Signature.getInstance(Ed25519) verify with certificate public key", () -> { Signature v = Signature.getInstance("Ed25519"); v.initVerify(e[0].getCertificate().getPublicKey()); v.update(msg); boolean ok = v.verify(hsig[0]); return v.getProvider().getName() + " " + ok; });
        step("B7 cleanup deleteEntry", () -> { if (ks[0] != null && ks[0].containsAlias(alias)) ks[0].deleteEntry(alias); return "ok"; });
        // C. the seal key (works per the report; a control)
        final String sealAlias = alias + ".seal";
        step("C1 AES-256-GCM AndroidKeyStore key + encrypt", () -> {
            javax.crypto.KeyGenerator kg = javax.crypto.KeyGenerator.getInstance("AES", "AndroidKeyStore");
            kg.init(new android.security.keystore.KeyGenParameterSpec.Builder(sealAlias, android.security.keystore.KeyProperties.PURPOSE_ENCRYPT | android.security.keystore.KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE).build());
            javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding"); c.init(javax.crypto.Cipher.ENCRYPT_MODE, kg.generateKey());
            int n = c.doFinal(msg).length; ks[0].deleteEntry(sealAlias); return "ciphertext " + n;
        });
        for (final Provider p : Security.getProviders()) {
            step("P provider " + p.getName() + " " + p.getVersionStr(), () -> {
                List<String> hits = new ArrayList<>();
                for (Provider.Service sv : p.getServices()) {
                    String a = sv.getAlgorithm().toUpperCase(Locale.ROOT);
                    if (a.contains("25519") || a.contains("EDDSA") || a.equals("XDH")) hits.add(sv.getType() + "." + sv.getAlgorithm());
                }
                Collections.sort(hits);
                return hits;
            });
        }
        line("DONE");
    }
}
