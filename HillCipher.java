package hillcipher;

public class HillCipher {
    private static final int MOD = 26;

    private static int mod(int n) { return ((n % MOD) + MOD) % MOD; }

    private static int inverseMod(int a) {
        a = mod(a);
        for (int x = 1; x < MOD; x++) if (mod(a * x) == 1) return x;
        throw new IllegalArgumentException("The key matrix determinant has no inverse modulo 26. Choose a valid key.");
    }

    private static int[][] inverseKey(int[][] k) {
        int det = mod(k[0][0] * k[1][1] - k[0][1] * k[1][0]);
        int invDet = inverseMod(det);
        return new int[][] {
            { mod(invDet * k[1][1]), mod(invDet * -k[0][1]) },
            { mod(invDet * -k[1][0]), mod(invDet * k[0][0]) }
        };
    }

    private static int[][] validateKey(int[][] k) {
        if (k == null || k.length != 2 || k[0].length != 2 || k[1].length != 2)
            throw new IllegalArgumentException("Enter a 2 x 2 key matrix.");
        inverseKey(k); // validates invertibility
        return k;
    }

    private static String lettersOnly(String text) {
        return text.toUpperCase().replaceAll("[^A-Z]", "");
    }

    public static String encrypt(String text, int[][] key) {
        validateKey(key);
        String clean = lettersOnly(text);
        if (clean.isEmpty()) throw new IllegalArgumentException("Enter a message containing letters A-Z.");
        if (clean.length() % 2 != 0) clean += "X";
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < clean.length(); i += 2) {
            int a = clean.charAt(i) - 'A', b = clean.charAt(i + 1) - 'A';
            out.append((char)('A' + mod(key[0][0] * a + key[0][1] * b)));
            out.append((char)('A' + mod(key[1][0] * a + key[1][1] * b)));
        }
        return out.toString();
    }

    public static String decrypt(String cipher, int[][] key) {
        validateKey(key);
        String clean = lettersOnly(cipher);
        if (clean.isEmpty()) throw new IllegalArgumentException("Ciphertext is empty.");
        if (clean.length() % 2 != 0) throw new IllegalArgumentException("Ciphertext length must be even.");
        int[][] inv = inverseKey(key);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < clean.length(); i += 2) {
            int a = clean.charAt(i) - 'A', b = clean.charAt(i + 1) - 'A';
            out.append((char)('A' + mod(inv[0][0] * a + inv[0][1] * b)));
            out.append((char)('A' + mod(inv[1][0] * a + inv[1][1] * b)));
        }
        return out.toString();
    }
}
