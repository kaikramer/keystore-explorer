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
package org.kse;

import org.kse.crypto.CryptoException;
import org.kse.crypto.keystore.KeyStoreType;
import org.kse.crypto.keystore.KeyStoreUtil;
import org.kse.crypto.keystore.KseKeyStore;
import org.kse.crypto.keystore.MsCapiStoreType;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.util.Enumeration;

import static org.kse.KSE.BC;

/**
 * Singleton that maintains authority certificates KeyStores.
 */
public class AuthorityCertificates {

    public static final String CACERTS_DEFAULT_PWD = "changeit";

    private static AuthorityCertificates authorityCertificates;
    private KseKeyStore caCertificates;
    private KseKeyStore windowsTrustedRootCertificates;

    private AuthorityCertificates() {
    }

    /**
     * Get singleton instance of authority certificates.
     *
     * @return Authority certificates
     */
    public static synchronized AuthorityCertificates getInstance() {
        if (authorityCertificates == null) {
            authorityCertificates = new AuthorityCertificates();
        }

        return authorityCertificates;
    }

    /**
     * Get CA Certificates KeyStore. If not set this is not loaded.
     * Instead load separately and set it for future reference.
     *
     * @return CA Certificates KeyStore
     */
    public KseKeyStore getCaCertificates() {
        return caCertificates;
    }

    /**
     * Set CA Certificates KeyStore.
     *
     * @param caCertificates CA Certificates KeyStore
     */
    public void setCaCertificates(KseKeyStore caCertificates) {
        this.caCertificates = caCertificates;
    }

    /**
     * Get the default location for the CA Certificates KeyStore.
     *
     * @return CA Certificates KeyStore default location
     */
    public static File getDefaultCaCertificatesLocation() {
        String javaInstallDir = System.getProperty("java.home");
        File cacertsFile = Path.of(javaInstallDir, "lib", "security", "cacerts").toFile();
        try {
            return cacertsFile.getCanonicalFile();
        } catch (IOException e) {
            return cacertsFile;
        }
    }

    /**
     * Get Windows Trusted Root Certificates KeyStore. If not set this is
     * loaded.
     *
     * @return Windows Trusted Root Certificates KeyStore
     * @throws CryptoException If a problem occurred getting the KeyStore
     */
    public KseKeyStore getWindowsTrustedRootCertificates() throws CryptoException {
        try {
            if (windowsTrustedRootCertificates == null) {
                KeyStore keyStore = KeyStore.getInstance(KeyStoreType.PKCS12.jce(), BC);
                keyStore.load(null);
                windowsTrustedRootCertificates = new KseKeyStore(keyStore);
                copyEntries(KeyStoreUtil.loadMsCapiStore(MsCapiStoreType.ROOT_CURRENTUSER), " ### user", windowsTrustedRootCertificates);
                copyEntries(KeyStoreUtil.loadMsCapiStore(MsCapiStoreType.ROOT_LOCALMACHINE), " ### machine", windowsTrustedRootCertificates);
            }
            return windowsTrustedRootCertificates;
        } catch (KeyStoreException | IOException | NoSuchAlgorithmException | CertificateException e) {
            throw new CryptoException(e);
        }
    }

    private static void copyEntries(KseKeyStore source, String aliasSuffix, KseKeyStore target) throws KeyStoreException {
        Enumeration<String> aliases = source.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            target.setCertificateEntry(alias + aliasSuffix, source.getCertificate(alias));
        }
    }

}
