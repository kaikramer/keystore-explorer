/*
 * Copyright 2004 - 2013 Wayne Grant
 *           2013 - 2026 Kai Kramer
 *
 * This file is part of KeyStore Explorer.
 *
 * KeyStore Explorer is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * KeyStore Explorer is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with KeyStore Explorer.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.kse.gui;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.bouncycastle.asn1.x500.X500Name;
import org.kse.KSE;
import org.kse.crypto.keypair.KeyPairType;
import org.kse.crypto.keypair.KeyPairUtil;
import org.kse.crypto.keystore.KeyStoreType;
import org.kse.crypto.keystore.KeyStoreUtil;
import org.kse.crypto.keystore.KseKeyStore;
import org.kse.crypto.provider.KseProvider;
import org.kse.crypto.signing.SignatureType;
import org.kse.crypto.x509.X509CertificateGenerator;
import org.kse.crypto.x509.X509CertificateVersion;
import org.kse.gui.passwordmanager.Password;
import org.kse.utilities.history.KeyStoreHistory;

/**
 * Builds in-memory keystores with different kinds of content for the column width tests.
 */
final class KeyStoreTableFixture {

    /**
     * Content variations of the keystore table.
     */
    enum Content {
        EMPTY,
        SINGLE_SHORT,
        LONG_ALIAS,
        LONG_DNS,
        MIXED_KEYS,
        WIDEST_NOT_LAST
    }

    private static final char[] PASSWORD = "password".toCharArray();
    private static final String SHORT_DN = "CN=Test";
    private static final String LONG_DN =
            "CN=A Rather Long Common Name For A Test Certificate, OU=Department Of Unreasonably Long Names, "
            + "O=Example Organisation With A Long Name Ltd., L=Some City, ST=Some State, C=DE";

    private static final Map<Content, KeyStoreHistory> HISTORIES = new EnumMap<>(Content.class);

    private static KeyPair rsa;
    private static KeyPair ec;
    private static KeyPair brainpool;
    private static KeyPair ed25519;
    private static KeyPair mlDsa;
    private static long serial = 1;

    private KeyStoreTableFixture() {
    }

    /**
     * Get the keystore for the given content variation. Keystores are created once and then reused.
     */
    static synchronized KeyStoreHistory history(Content content) throws Exception {
        KeyStoreHistory history = HISTORIES.get(content);
        if (history == null) {
            history = newHistory(content);
            HISTORIES.put(content, history);
        }
        return history;
    }

    /**
     * Create a new keystore for the given content variation.
     */
    static synchronized KeyStoreHistory newHistory(Content content) throws Exception {
        initKeyPairs();
        return new KeyStoreHistory(create(content), content.name(), new Password(PASSWORD), null);
    }

    private static void initKeyPairs() throws Exception {
        if (rsa != null) {
            return;
        }
        Security.addProvider(KSE.BC);
        Security.addProvider(new KseProvider());

        rsa = KeyPairUtil.generateKeyPair(KeyPairType.RSA, 2048, KSE.BC);
        ec = KeyPairUtil.generateECKeyPair("P-256", KSE.BC);
        brainpool = KeyPairUtil.generateECKeyPair("brainpoolP512r1", KSE.BC);
        ed25519 = KeyPairUtil.generateKeyPair(KeyPairType.ED25519, KSE.BC);
        mlDsa = KeyPairUtil.generateKeyPair(KeyPairType.MLDSA44, KSE.BC);
    }

    private static KseKeyStore create(Content content) throws Exception {
        KseKeyStore keyStore = KeyStoreUtil.create(KeyStoreType.JKS);

        switch (content) {
        case EMPTY:
            break;
        case SINGLE_SHORT:
            addKeyPair(keyStore, "key", rsa, SignatureType.SHA256_RSA, SHORT_DN, 365);
            break;
        case LONG_ALIAS:
            addKeyPair(keyStore, "key", rsa, SignatureType.SHA256_RSA, SHORT_DN, 365);
            addKeyPair(keyStore, "a very long entry name that somebody typed in to describe the certificate (2026)",
                       ec, SignatureType.SHA256_ECDSA, SHORT_DN, 365);
            break;
        case LONG_DNS:
            addKeyPair(keyStore, "server", rsa, SignatureType.SHA256_RSA, LONG_DN, 365);
            addTrustedCert(keyStore, "root ca", rsa, SignatureType.SHA256_RSA, LONG_DN.replace("CN=A", "CN=The"),
                           3650);
            addTrustedCert(keyStore, "short", ec, SignatureType.SHA256_ECDSA, SHORT_DN, 10);
            break;
        case MIXED_KEYS:
            addKeyPair(keyStore, "rsa", rsa, SignatureType.SHA256_RSA, "CN=RSA, O=Example", 365);
            addKeyPair(keyStore, "ec", ec, SignatureType.SHA256_ECDSA, "CN=EC, O=Example", 10);
            addKeyPair(keyStore, "brainpool", brainpool, SignatureType.SHA256_ECDSA, "CN=Brainpool, O=Example", -5);
            addKeyPair(keyStore, "ed25519", ed25519, SignatureType.ED25519, "CN=Ed25519, O=Example", 365);
            addKeyPair(keyStore, "ml-dsa", mlDsa, SignatureType.MLDSA44, "CN=ML-DSA, O=Example", 365);
            addTrustedCert(keyStore, "trusted", rsa, SignatureType.SHA256_RSA, "CN=Trusted, O=Example", 3650);
            break;
        case WIDEST_NOT_LAST:
            // entries are sorted by alias, so the widest values are in the first row and the narrowest in the last
            addKeyPair(keyStore, "a long entry name that is not in the last row of the table", brainpool,
                       SignatureType.SHA256_ECDSA, LONG_DN, 365);
            for (int i = 0; i < 20; i++) {
                addTrustedCert(keyStore, "m" + i, rsa, SignatureType.SHA256_RSA, "CN=Cert " + i, 365);
            }
            addTrustedCert(keyStore, "z", ed25519, SignatureType.ED25519, "CN=Z", 365);
            break;
        }

        return keyStore;
    }

    private static void addKeyPair(KseKeyStore keyStore, String alias, KeyPair keyPair, SignatureType signatureType,
                                   String dn, int validDays) throws Exception {
        X509Certificate cert = selfSigned(keyPair, signatureType, dn, validDays);
        keyStore.setKeyEntry(alias, keyPair.getPrivate(), PASSWORD, new Certificate[] { cert });
    }

    private static void addTrustedCert(KseKeyStore keyStore, String alias, KeyPair keyPair,
                                       SignatureType signatureType, String dn, int validDays) throws Exception {
        keyStore.setCertificateEntry(alias, selfSigned(keyPair, signatureType, dn, validDays));
    }

    private static X509Certificate selfSigned(KeyPair keyPair, SignatureType signatureType, String dn, int validDays)
            throws Exception {
        Date start = new Date(System.currentTimeMillis() - TimeUnit.DAYS.toMillis(30));
        Date end = new Date(System.currentTimeMillis() + TimeUnit.DAYS.toMillis(validDays));
        return new X509CertificateGenerator(X509CertificateVersion.VERSION3).generateSelfSigned(
                new X500Name(dn), start, end, keyPair.getPublic(), keyPair.getPrivate(), signatureType,
                BigInteger.valueOf(serial++));
    }
}
