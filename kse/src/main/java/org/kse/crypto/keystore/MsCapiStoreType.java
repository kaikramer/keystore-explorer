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
package org.kse.crypto.keystore;

/**
 * Enumeration of MS CAPI Certificate Store Types supported by the KeyStoreUtil
 * class.
 */
public enum MsCapiStoreType {
    PERSONAL_CURRENTUSER("Windows-MY-CURRENTUSER", KeyStoreType.MS_CAPI_PERSONAL_CURRENTUSER),
    PERSONAL_LOCALMACHINE("Windows-MY-LOCALMACHINE", KeyStoreType.MS_CAPI_PERSONAL_LOCALMACHINE),
    ROOT_CURRENTUSER("Windows-ROOT-CURRENTUSER", KeyStoreType.MS_CAPI_ROOT_CURRENTUSER),
    ROOT_LOCALMACHINE("Windows-ROOT-LOCALMACHINE", KeyStoreType.MS_CAPI_ROOT_LOCALMACHINE);

    private final String jce;
    private final KeyStoreType keyStoreType;

    MsCapiStoreType(String jce, KeyStoreType keyStoreType) {
        this.jce = jce;
        this.keyStoreType = keyStoreType;
    }

    /**
     * Get MsCapiStoreType type JCE name.
     *
     * @return JCE name
     */
    public String jce() {
        return jce;
    }

    /**
     * Get KeyStoreType type.
     *
     * @return the key store type
     */
    public KeyStoreType keyStoreType() {
        return keyStoreType;
    }

}
