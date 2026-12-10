import java.io.FileReader;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Base64;
import java.util.Properties;
import java.util.UUID;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Signs and verifies ES256K test vectors with Bouncy Castle, so they can be exchanged with
 * jose-swift. It is run by {@code ../BouncyCastleInteropTests.swift} with the Java source launcher,
 * the class path comes from the {@code pom.xml} next to this file.
 *
 * <pre>
 *   BCInterop sign &lt;vectors-file&gt; &lt;count&gt;   Generates count vectors signed by Bouncy Castle.
 *   BCInterop verify &lt;vectors-file&gt;         Verifies every vector in the file with Bouncy Castle.
 * </pre>
 *
 * The vectors file is a list of {@code key=value} lines:
 *
 * <pre>
 *   count=n
 *   i.x, i.y     secp256k1 public key coordinates, base64url
 *   i.payload    signed bytes, base64url
 *   i.raw        signature as 64 bytes big-endian R || S, base64url
 *   i.der        signature DER encoded, base64url
 *   i.jws        JWS compact serialization with alg ES256K
 * </pre>
 *
 * {@code verify} exits with status 1 when a vector does not verify.
 */
public final class BCInterop {

    private static final String PROVIDER = "BC";
    /** Signature as DER, the default output of Bouncy Castle and the JCA. */
    private static final String DER = "SHA256withECDSA";
    /** Signature as 64 bytes big-endian R || S, the format JWS uses (RFC 7518 section 3.4). */
    private static final String RAW = "SHA256withPLAIN-ECDSA";
    private static final String JWS_HEADER = "{\"alg\":\"ES256K\"}";

    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        if (args.length == 3 && args[0].equals("sign")) {
            sign(args[1], Integer.parseInt(args[2]));
        } else if (args.length == 2 && args[0].equals("verify")) {
            System.exit(verify(args[1]) ? 0 : 1);
        } else {
            System.out.println("usage: BCInterop sign <vectors-file> <count> | verify <vectors-file>");
            System.exit(2);
        }
    }

    private static void sign(String path, int count) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", PROVIDER);
        generator.initialize(new ECGenParameterSpec("secp256k1"));

        try (PrintWriter out = new PrintWriter(path, StandardCharsets.UTF_8)) {
            out.println("count=" + count);
            for (int index = 0; index < count; index++) {
                KeyPair keyPair = generator.generateKeyPair();
                ECPoint point = ((ECPublicKey) keyPair.getPublic()).getW();
                byte[] payload = ("bouncy castle vector " + index + " " + UUID.randomUUID())
                        .getBytes(StandardCharsets.UTF_8);

                String signingInput = ENCODER.encodeToString(JWS_HEADER.getBytes(StandardCharsets.UTF_8))
                        + "." + ENCODER.encodeToString(payload);
                byte[] jwsSignature = signature(RAW, keyPair, signingInput.getBytes(StandardCharsets.US_ASCII));

                out.println(index + ".x=" + ENCODER.encodeToString(coordinate(point.getAffineX())));
                out.println(index + ".y=" + ENCODER.encodeToString(coordinate(point.getAffineY())));
                out.println(index + ".payload=" + ENCODER.encodeToString(payload));
                out.println(index + ".raw=" + ENCODER.encodeToString(signature(RAW, keyPair, payload)));
                out.println(index + ".der=" + ENCODER.encodeToString(signature(DER, keyPair, payload)));
                out.println(index + ".jws=" + signingInput + "." + ENCODER.encodeToString(jwsSignature));
            }
        }
        System.out.println("Bouncy Castle signed " + count + " vectors");
    }

    private static boolean verify(String path) throws Exception {
        Properties vectors = new Properties();
        try (FileReader reader = new FileReader(path, StandardCharsets.UTF_8)) {
            vectors.load(reader);
        }
        int count = Integer.parseInt(vectors.getProperty("count"));
        int raw = 0, der = 0, jws = 0;

        for (int index = 0; index < count; index++) {
            PublicKey key = publicKey(
                    DECODER.decode(vectors.getProperty(index + ".x")),
                    DECODER.decode(vectors.getProperty(index + ".y")));
            byte[] payload = DECODER.decode(vectors.getProperty(index + ".payload"));

            if (isValid(RAW, key, payload, DECODER.decode(vectors.getProperty(index + ".raw")))) raw++;
            if (isValid(DER, key, payload, DECODER.decode(vectors.getProperty(index + ".der")))) der++;

            String compact = vectors.getProperty(index + ".jws");
            int lastDot = compact.lastIndexOf('.');
            byte[] signingInput = compact.substring(0, lastDot).getBytes(StandardCharsets.US_ASCII);
            if (isValid(RAW, key, signingInput, DECODER.decode(compact.substring(lastDot + 1)))) jws++;
        }

        boolean allPassed = report("raw", raw, count);
        allPassed &= report("der", der, count);
        allPassed &= report("jws", jws, count);
        return allPassed;
    }

    private static boolean report(String name, int passed, int count) {
        boolean ok = passed == count;
        System.out.println("Bouncy Castle verify " + name + ": " + passed + "/" + count + "  " + (ok ? "OK" : "FAILED"));
        return ok;
    }

    private static byte[] signature(String algorithm, KeyPair keyPair, byte[] data) throws Exception {
        Signature signer = Signature.getInstance(algorithm, PROVIDER);
        signer.initSign(keyPair.getPrivate());
        signer.update(data);
        return signer.sign();
    }

    private static boolean isValid(String algorithm, PublicKey key, byte[] data, byte[] signature) {
        try {
            Signature verifier = Signature.getInstance(algorithm, PROVIDER);
            verifier.initVerify(key);
            verifier.update(data);
            return verifier.verify(signature);
        } catch (Exception e) {
            return false;
        }
    }

    private static PublicKey publicKey(byte[] x, byte[] y) throws Exception {
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC", PROVIDER);
        parameters.init(new ECGenParameterSpec("secp256k1"));
        ECParameterSpec curve = parameters.getParameterSpec(ECParameterSpec.class);
        ECPoint point = new ECPoint(new BigInteger(1, x), new BigInteger(1, y));
        return KeyFactory.getInstance("EC", PROVIDER).generatePublic(new ECPublicKeySpec(point, curve));
    }

    /** A curve coordinate as exactly 32 bytes, big-endian, as JWK requires. */
    private static byte[] coordinate(BigInteger value) {
        byte[] bytes = value.toByteArray();
        byte[] result = new byte[32];
        int length = Math.min(bytes.length, 32);
        System.arraycopy(bytes, bytes.length - length, result, 32 - length, length);
        return result;
    }
}
