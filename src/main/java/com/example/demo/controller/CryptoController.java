package com.example.demo.controller;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.crypto.KeyAgreement;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Demo endpoints for Snyk Code's "Use of non-post-quantum cryptography" rule.
 *
 * Every method whose name starts with {@code legacy} uses a public-key algorithm that the
 * NSA's December 2026 post-quantum advisory lists as a migration target, so Snyk Code
 * reports it as a low severity finding that names the algorithm. The {@code interim}
 * methods use algorithms the advisory permits in the interim (RSA 3072+, P-384/P-521):
 * they are still quantum-vulnerable, but the rule does not report them.
 *
 * Only public values (public key, signature) are ever returned.
 */
@RestController
public class CryptoController {

    // ---- Reported: algorithms the advisory names for migration ----

    /** RSA below 3072 bits. */
    @GetMapping("/crypto/rsa-2048")
    public Map<String, String> legacyRsa(@RequestParam(defaultValue = "hello") String message)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return sign(generator.generateKeyPair(), Signature.getInstance("SHA256withRSA"), message);
    }

    /** Elliptic curve other than P-384 / P-521 (here P-256). */
    @GetMapping("/crypto/ec-p256")
    public Map<String, String> legacyEllipticCurve(@RequestParam(defaultValue = "hello") String message)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return sign(generator.generateKeyPair(), Signature.getInstance("SHA256withECDSA"), message);
    }

    /** DSA. */
    @GetMapping("/crypto/dsa")
    public Map<String, String> legacyDsa(@RequestParam(defaultValue = "hello") String message)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");
        generator.initialize(2048);
        return sign(generator.generateKeyPair(), Signature.getInstance("SHA256withDSA"), message);
    }

    /** EdDSA. */
    @GetMapping("/crypto/ed25519")
    public Map<String, String> legacyEdDsa(@RequestParam(defaultValue = "hello") String message)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
        return sign(generator.generateKeyPair(), Signature.getInstance("Ed25519"), message);
    }

    /** Diffie-Hellman below 3072 bits. */
    @GetMapping("/crypto/dh-2048")
    public Map<String, String> legacyDiffieHellman() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DH");
        generator.initialize(2048);
        KeyPair local = generator.generateKeyPair();

        // Agree a shared secret with a second party; the secret itself is never returned.
        KeyPairGenerator peerGenerator = KeyPairGenerator.getInstance("DH");
        peerGenerator.initialize(((javax.crypto.interfaces.DHPublicKey) local.getPublic()).getParams());
        KeyPair peer = peerGenerator.generateKeyPair();

        KeyAgreement agreement = KeyAgreement.getInstance("DH");
        agreement.init(local.getPrivate());
        agreement.doPhase(peer.getPublic(), true);

        Map<String, String> response = new LinkedHashMap<>();
        response.put("algorithm", "DH");
        response.put("publicKey", Base64.getEncoder().encodeToString(local.getPublic().getEncoded()));
        response.put("sharedSecretBytes", String.valueOf(agreement.generateSecret().length));
        return response;
    }

    // ---- Not reported: permitted in the interim, still quantum-vulnerable ----

    /** RSA at 3072 bits or more. */
    @GetMapping("/crypto/rsa-3072")
    public Map<String, String> interimRsa(@RequestParam(defaultValue = "hello") String message)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return sign(generator.generateKeyPair(), Signature.getInstance("SHA384withRSA"), message);
    }

    /** Elliptic curve P-384. */
    @GetMapping("/crypto/ec-p384")
    public Map<String, String> interimEllipticCurve(@RequestParam(defaultValue = "hello") String message)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        return sign(generator.generateKeyPair(), Signature.getInstance("SHA384withECDSA"), message);
    }

    private static Map<String, String> sign(KeyPair keyPair, Signature signature, String message)
            throws GeneralSecurityException {
        signature.initSign(keyPair.getPrivate());
        signature.update(message.getBytes(StandardCharsets.UTF_8));

        Map<String, String> response = new LinkedHashMap<>();
        response.put("algorithm", keyPair.getPublic().getAlgorithm());
        response.put("signatureAlgorithm", signature.getAlgorithm());
        response.put("publicKey", Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded()));
        response.put("signature", Base64.getEncoder().encodeToString(signature.sign()));
        return response;
    }
}
