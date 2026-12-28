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
package org.kse.crypto.x509;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.kse.utilities.asn1.Asn1Dump;

class X509ExtYubicoPivTest {

    // value is the content of the extension's outer OCTET STRING
    @ParameterizedTest
    @CsvSource({
            "1.3.6.1.4.1.41482.3.3, 050403, 5.4.3",
            "1.3.6.1.4.1.41482.3.7, 020400BC614E, 12345678",
            "1.3.6.1.4.1.41482.3.8, 0203, Cached",
            "1.3.6.1.4.1.41482.3.9, 83, USB-C Keychain (FIPS)",
            "1.3.6.1.4.1.41482.3.9, 7F, 0x7F",
    })
    void stringValueAndAsn1Dump(String oid, String hex, String expected) throws Exception {
        byte[] content = new byte[hex.length() / 2];
        for (int i = 0; i < content.length; i++) {
            content[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
        }
        X509Ext extension = new X509Ext(oid, X509Ext.wrapInOctetString(content), false);

        assertThat(extension.getStringValue()).contains(expected);
        assertThat(new Asn1Dump().dump(extension)).isNotBlank();
    }
}

