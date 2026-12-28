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

import static org.kse.crypto.x509.CertificatePolicyQualifierType.PKIX_CPS_POINTER_QUALIFIER;
import static org.kse.crypto.x509.CertificatePolicyQualifierType.PKIX_USER_NOTICE_QUALIFIER;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.text.MessageFormat;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.ResourceBundle;

import org.bouncycastle.asn1.ASN1BMPString;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1PrintableString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.ASN1UTCTime;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERGeneralString;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DLSequence;
import org.bouncycastle.asn1.isismtt.x509.AdmissionSyntax;
import org.bouncycastle.asn1.isismtt.x509.Admissions;
import org.bouncycastle.asn1.isismtt.x509.DeclarationOfMajority;
import org.bouncycastle.asn1.isismtt.x509.MonetaryLimit;
import org.bouncycastle.asn1.isismtt.x509.NamingAuthority;
import org.bouncycastle.asn1.isismtt.x509.ProcurationSyntax;
import org.bouncycastle.asn1.isismtt.x509.ProfessionInfo;
import org.bouncycastle.asn1.misc.NetscapeCertType;
import org.bouncycastle.asn1.smime.SMIMECapability;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.DirectoryString;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Attribute;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.DisplayText;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.asn1.x509.IssuerSerial;
import org.bouncycastle.asn1.x509.IssuingDistributionPoint;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.bouncycastle.asn1.x509.NoticeReference;
import org.bouncycastle.asn1.x509.PolicyConstraints;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.asn1.x509.PolicyMappings;
import org.bouncycastle.asn1.x509.PrivateKeyUsagePeriod;
import org.bouncycastle.asn1.x509.ReasonFlags;
import org.bouncycastle.asn1.x509.SubjectDirectoryAttributes;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.asn1.x509.UserNotice;
import org.bouncycastle.asn1.x509.qualified.BiometricData;
import org.bouncycastle.asn1.x509.qualified.Iso4217CurrencyCode;
import org.bouncycastle.asn1.x509.qualified.MonetaryValue;
import org.bouncycastle.asn1.x509.qualified.QCStatement;
import org.bouncycastle.asn1.x509.qualified.SemanticsInformation;
import org.bouncycastle.asn1.x509.qualified.TypeOfBiometricData;
import org.kse.utilities.StringUtils;
import org.kse.utilities.io.HexUtil;
import org.kse.utilities.io.IndentSequence;
import org.kse.utilities.oid.ObjectIdUtil;

/**
 * Holds the information of an X.509 extension and provides the ability to get
 * the extension's name and value as a string.
 */
public class X509Ext {
    private static ResourceBundle res = ResourceBundle.getBundle("org/kse/crypto/x509/resources");

    private String name;
    private ASN1ObjectIdentifier oid;
    private byte[] value;
    private boolean critical;

    public static final IndentSequence INDENT = IndentSequence.FOUR_SPACES;
    public static final String NEWLINE = "\n";

    /**
     * Construct a new immutable X509Ext.
     *
     * @param oid      X509Extension object identifier
     * @param value    X509Extension value as a DER-encoded OCTET string
     * @param critical Critical extension?
     */
    public X509Ext(ASN1ObjectIdentifier oid, byte[] value, boolean critical) {
        this.oid = oid;
        this.name = lookupFriendlyName(oid);
        this.critical = critical;

        this.value = new byte[value.length];
        System.arraycopy(value, 0, this.value, 0, this.value.length);
    }

    /**
     * Construct a new immutable X509Ext.
     *
     * @param oid      X509Extension object identifier
     * @param value    X509Extension value as a DER-encoded OCTET string
     * @param critical Critical extension?
     */
    public X509Ext(String oid, byte[] value, boolean critical) {
        this(new ASN1ObjectIdentifier(oid), value, critical);
    }

    /**
     * Get extension object identifier.
     *
     * @return X509Extension object identifier
     */
    public ASN1ObjectIdentifier getOid() {
        return oid;
    }

    /**
     * Get extension value as a DER-encoded OCTET string.
     *
     * @return X509Extension value
     */
    public byte[] getValue() {
        byte[] val = new byte[this.value.length];
        System.arraycopy(this.value, 0, val, 0, this.value.length);
        return val;
    }

    /**
     * Is extension critical?
     *
     * @return True if is, false otherwise
     */
    public boolean isCriticalExtension() {
        return critical;
    }

    /**
     * Get extension name.
     *
     * @return X509Extension name or null if unknown
     */
    public String getName() {
        return name;
    }

    /**
     * Get extension value as a string.
     *
     * @return X509Extension value as a string
     * @throws IOException If an ASN.1 coding problem occurs
     * @throws IOException If an I/O problem occurs
     */
    public String getStringValue() throws IOException {

        // Convert value from DER encoded octet string value to binary DER encoding
        byte[] octets = unwrapExtension(this.value);

        X509ExtensionType type = X509ExtensionType.resolveOid(oid.getId());

        switch (type) {
        case ENTRUST_VERSION_INFORMATION:
            return getEntrustVersionInformationStringValue(octets);
        case AUTHORITY_INFORMATION_ACCESS:
            return getAuthorityInformationAccessStringValue(octets);
        case SUBJECT_INFORMATION_ACCESS:
            return getSubjectInformationAccessStringValue(octets);
        case SUBJECT_DIRECTORY_ATTRIBUTES:
            return getSubjectDirectoryAttributesStringValue(octets);
        case SUBJECT_KEY_IDENTIFIER:
            return getSubjectKeyIdentifierStringValue(octets);
        case KEY_USAGE:
            return getKeyUsageStringValue(octets);
        case PRIVATE_KEY_USAGE_PERIOD:
            return getPrivateKeyUsagePeriodStringValue(octets);
        case SUBJECT_ALTERNATIVE_NAME:
            return getSubjectAlternativeNameStringValue(octets);
        case ISSUER_ALTERNATIVE_NAME:
            return getIssuerAlternativeNameStringValue(octets);
        case BASIC_CONSTRAINTS:
            return getBasicConstraintsStringValue(octets);
        case CRL_NUMBER:
            return getCrlNumberStringValue(octets);
        case REASON_CODE:
            return getReasonCodeStringValue(octets);
        case HOLD_INSTRUCTION_CODE:
            return getHoldInstructionCodeStringValue(octets);
        case INVALIDITY_DATE:
            return getInvalidityDateStringValue(octets);
        case DELTA_CRL_INDICATOR:
            return getDeltaCrlIndicatorStringValue(octets);
        case ISSUING_DISTRIBUTION_POINT:
            return getIssuingDistributionPointStringValue(octets);
        case CERTIFICATE_ISSUER:
            return getCertificateIssuerStringValue(octets);
        case NAME_CONSTRAINTS:
            return getNameConstraintsStringValue(octets);
        case CRL_DISTRIBUTION_POINTS:
            return getCrlDistributionPointsStringValue(octets);
        case CERTIFICATE_POLICIES:
            return getCertificatePoliciesStringValue(octets);
        case POLICY_MAPPINGS:
            return getPolicyMappingsStringValue(octets);
        case AUTHORITY_KEY_IDENTIFIER:
            return getAuthorityKeyIdentifierStringValue(octets);
        case POLICY_CONSTRAINTS:
            return getPolicyConstraintsStringValue(octets);
        case EXTENDED_KEY_USAGE:
            return getExtendedKeyUsageStringValue(octets);
        case FRESHEST_CRL:
            return getFreshestCrlStringValue(octets);
        case INHIBIT_ANY_POLICY:
            return getInhibitAnyPolicyStringValue(octets);
        case NETSCAPE_CERTIFICATE_TYPE:
            return getNetscapeCertificateTypeStringValue(octets);
        case NETSCAPE_BASE_URL:
            return getNetscapeBaseUrlStringValue(octets);
        case NETSCAPE_REVOCATION_URL:
            return getNetscapeRevocationUrlStringValue(octets);
        case NETSCAPE_CA_REVOCATION_URL:
            return getNetscapeCaRevocationUrlStringValue(octets);
        case NETSCAPE_CERTIFICATE_RENEWAL_URL:
            return getNetscapeCertificateRenewalStringValue(octets);
        case NETSCAPE_CA_POLICY_URL:
            return getNetscapeCaPolicyUrlStringValue(octets);
        case NETSCAPE_SSL_SERVER_NAME:
            return getNetscapeSslServerNameStringValue(octets);
        case NETSCAPE_COMMENT:
            return getNetscapeCommentStringValue(octets);
        case BIOMETRIC_INFO:
            return getBiometricInfoStringValue(octets);
        case QC_STATEMENTS:
            return getQcStatementsStringValue(octets);
        case MASA_URL:
            return getIA5String(octets);
        case OCSP_NO_CHECK:
            return getOcspNoCheckStringValue();
        case LIABILITY_LIMITATION_FLAG:
            return getLiabilityLimitationFlagStringValue(octets);
        case DATE_OF_CERT_GEN:
            return getDateOfCertGenStringValue(octets);
        case PROCURATION:
            return getProcurationStringValue(octets);
        case ADMISSION:
            return getAdmissionStringValue(octets);
        case MONETARY_LIMIT:
            return getMonetaryLimitStringValue(octets);
        case DECLARATION_OF_MAJORITY:
            return getDeclarationOfMajorityStringValue(octets);
        case ICCSN:
            return getICCSNStringValue(octets);
        case RESTRICTION:
            return getRestrictionStringValue(octets);
        case ADDITIONAL_INFORMATION:
            return getAdditionalInformationStringValue(octets);
        case VALIDITY_MODEL:
            return getValidityModelStringValue(octets);
        case MS_ENROLL_CERT_TYPE_EXTENSION:
            return getMsCertTypeStringValue(octets);
        case MS_CA_VERSION:
            return getMsCaVersionStringValue(octets);
        case MS_CRL_NEXT_PUBLISH:
            return getMsCrlNextPublishStringValue(octets);
        case MS_CERTIFICATE_TEMPLATE:
            return getMsCertificateTemplateStringValue(octets);
        case MS_APPLICATION_POLICIES:
            return getMsApplicationPoliciesStringValue(octets);
        case MS_NTDS_CA_SECURITY_EXT:
            return getMsNtdsCaSecurityExtStringValue(octets);
        case SMIME_CAPABILITIES:
            return getSMIMECapabilitiesStringValue(octets);
        case VS_CZAG:
        case VS_FIDELITY_TOKEN:
        case VS_IN_BOX_V1:
        case VS_IN_BOX_V2:
        case VS_SERIAL_NUMBER_ROLLOVER:
        case VS_ON_SITE_JURISDICTION_HASH:
            // most VeriSign extensions contain just an IA5STRING
            return getIA5String(octets);
        case VS_TOKEN_TYPE:
        case VS_UNKNOWN:
            return getBitString(octets);
        case VS_NON_VERIFIED:
            return getVeriSignNonVerified(octets);
        case GO_CT_SCTS:
            return getSCTs(octets);
        case YUBICO_PIV_FIRMWARE_VERSION:
            return getYubicoPivFirmwareVersionStringValue(octets);
        case YUBICO_PIV_SERIAL_NUMBER:
            return getYubicoPivSerialNumberStringValue(octets);
        case YUBICO_PIV_PIN_TOUCH_POLICY:
            return getYubicoPivPinTouchPolicyStringValue(octets);
        case YUBICO_PIV_FORM_FACTOR:
            return getYubicoPivFormFactorStringValue(octets);
        default:
            // X509Extension not recognized or means to output it not defined - just dump out hex and clear text
            return HexUtil.getHexClearDump(octets);
        }
    }

    /**
     * Remove octet string wrapper around extension value
     *
     * @param extensionValue Extension value wrapped in ASN.1 octet string
     * @return extension value without octet string wrapper
     */
    public static byte[] unwrapExtension(byte[] extensionValue) {
        ASN1OctetString octetString = ASN1OctetString.getInstance(extensionValue);
        return octetString.getOctets();
    }

    /**
     * Add DER octet string wrapper around extension value
     *
     * @param extensionValue Extension value
     * @return extension value wrapped in octet string
     */
    public static byte[] wrapInOctetString(byte[] extensionValue) throws IOException {
        return new DEROctetString(extensionValue).getEncoded(ASN1Encoding.DER);
    }

    /**
     * Gets the Subject Key Identifier extension for the certificate.
     *
     * @param cert The certificate with or without a Subject Key Identifier extension.
     * @return The SubjectKeyIdentifier if present else null.
     */
    public static SubjectKeyIdentifier getSubjectKeyIdentifier(X509Certificate cert) {
        byte[] skiExtBytes = cert.getExtensionValue(X509ExtensionType.SUBJECT_KEY_IDENTIFIER.oid());
        if (skiExtBytes == null) {
            return null;
        }
        return SubjectKeyIdentifier.getInstance(unwrapExtension(skiExtBytes));
    }

    private static String lookupFriendlyName(ASN1ObjectIdentifier oid) {
        X509ExtensionType type = X509ExtensionType.resolveOid(oid.getId());

        if (type != X509ExtensionType.UNKNOWN) {
            return type.friendly();
        }

        // use a full OID registry as fallback
        String friendlyName = ObjectIdUtil.getFriendlyName(oid.getId());
        if (friendlyName != null) {
            return friendlyName;
        }

        return X509ExtensionType.UNKNOWN.friendly();
    }

    private static String getIA5String(byte[] value) {
        ASN1IA5String ia5String = ASN1IA5String.getInstance(value);
        return ia5String.getString();
    }

    private static String getIA5String(ASN1Encodable value) {
        ASN1IA5String ia5String = ASN1IA5String.getInstance(value);
        return ia5String.getString();
    }

    private String getSCTs(byte[] octets) throws IOException {
        try (ASN1InputStream asn1InputStream = new ASN1InputStream(new ByteArrayInputStream(octets))) {
            ASN1OctetString octetString = (ASN1OctetString) asn1InputStream.readObject();
            byte[] sctListBytes = octetString.getOctets();
            List<SignedCertificateTimestamp> sctList = SignedCertificateTimestamp.deserializeSct(sctListBytes);
            int sctIndex = 1;
            StringBuilder sb = new StringBuilder();
            for (SignedCertificateTimestamp sct : sctList) {
                sb.append(MessageFormat.format(res.getString("SignedCertificateTimestamp"), sctIndex++));
                sb.append(NEWLINE);
                sb.append(INDENT);
                sb.append(MessageFormat.format(res.getString("SCTVersion"), sct.getVersion()));
                sb.append(NEWLINE);
                sb.append(INDENT);
                sb.append(MessageFormat.format(res.getString("SCTLogId"), HexUtil.getHexString(sct.getLogId())));
                sb.append(NEWLINE);
                sb.append(INDENT);
                sb.append(MessageFormat.format(res.getString("SCTTimestamp"), StringUtils.formatDate(sct.getTimestamp())));
                sb.append(NEWLINE);
                sb.append(INDENT);
                String valueExtensions = sct.getExtensions().length == 0 ? res.getString("NoValue")
                        : HexUtil.getHexString(sct.getExtensions());
                sb.append(MessageFormat.format(res.getString("SCTExtensions"), valueExtensions));
                sb.append(NEWLINE);
                sb.append(INDENT);
                sb.append(MessageFormat.format(res.getString("SCTSignature"), sct.getSignature().getHashAlgorithm(),
                        sct.getSignature().getSignatureAlgorithm()));
                sb.append(NEWLINE);
            }
            return sb.toString();
        }
    }

    private static String getEntrustVersionInformationStringValue(byte[] value) throws IOException {
        // @formatter:off
        /*
            EntrustVersInfoSyntax ::= OCTET STRING

            entrustVersInfo EXTENSION ::= { SYNTAX EntrustVersInfoSyntax IDENTIFIED BY {id-entrust 0} }

            EntrustVersInfoSyntax ::= ASN1Sequence {
                entrustVers GeneralString,
                entrustInfoFlags EntrustInfoFlags
            }

            EntrustInfoFlags ::= BIT STRING {
                keyUpdateAllowed newExtensions (1),
                pKIXCertificate (2)
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        ASN1Sequence entrustVersInfo = (ASN1Sequence) ASN1Primitive.fromByteArray(value);

        DERGeneralString entrustVers = (DERGeneralString) entrustVersInfo.getObjectAt(0);
        DERBitString entrustInfoFlags = (DERBitString) entrustVersInfo.getObjectAt(1);

        sb.append(MessageFormat.format(res.getString("EntrustVersion"), entrustVers.getString()));
        sb.append(NEWLINE);
        sb.append(MessageFormat.format(res.getString("EntrustInformationFlags"), entrustInfoFlags.getString()));
        sb.append(NEWLINE);

        return sb.toString();
    }

    private static String getAuthorityInformationAccessStringValue(byte[] value) throws IOException {
        // @formatter:off
        /*
            AuthorityInfoAccessSyntax ::= ASN1Sequence SIZE (1..MAX) OF AccessDescription

            AccessDescription ::= ASN1Sequence {
                accessMethod OBJECT IDENTIFIER,
                accessLocation GeneralName
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        AuthorityInformationAccess authorityInfoAccess = AuthorityInformationAccess.getInstance(value);

        int accessDesc = 0;

        for (AccessDescription accessDescription : authorityInfoAccess.getAccessDescriptions()) {
            accessDesc++;

            // Convert OID to access method
            ASN1ObjectIdentifier accessMethod = accessDescription.getAccessMethod();

            AccessMethodType accessMethodType = AccessMethodType.resolveOid(accessMethod.getId());

            String accessMethodStr;

            if (accessMethodType != null) {
                accessMethodStr = accessMethodType.friendly();
            } else {
                // Unrecognised Access Method OID
                accessMethodStr = ObjectIdUtil.toString(accessMethod);
            }

            GeneralName accessLocation = accessDescription.getAccessLocation();

            String accessLocationStr = GeneralNameUtil.toString(accessLocation);

            sb.append(MessageFormat.format(res.getString("AuthorityInformationAccess"), accessDesc));
            sb.append(NEWLINE);
            sb.append(INDENT);
            sb.append(MessageFormat.format(res.getString("AccessMethod"), accessMethodStr));
            sb.append(NEWLINE);
            sb.append(INDENT);
            sb.append(res.getString("AccessLocation"));
            sb.append(NEWLINE);
            sb.append(INDENT.toString(2));
            sb.append(accessLocationStr);
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getSubjectInformationAccessStringValue(byte[] value) throws IOException {
        // @formatter:off
        /*
            SubjectInfoAccessSyntax ::= ASN1Sequence SIZE (1..MAX) OF AccessDescription

            AccessDescription ::= ASN1Sequence {
                accessMethod OBJECT IDENTIFIER,
                accessLocation GeneralName
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        SubjectInfoAccess subjectInfoAccess = SubjectInfoAccess.getInstance(value);

        int accessDesc = 0;

        for (AccessDescription accessDescription : subjectInfoAccess.getAccessDescriptionList()) {
            accessDesc++;

            // Convert OID to access method
            ASN1ObjectIdentifier accessMethod = accessDescription.getAccessMethod();

            AccessMethodType accessMethodType = AccessMethodType.resolveOid(accessMethod.getId());

            String accessMethodStr;

            if (accessMethodType != null) {
                accessMethodStr = accessMethodType.friendly();
            } else {
                // Unrecognised Access Method OID
                accessMethodStr = ObjectIdUtil.toString(accessMethod);
            }

            GeneralName accessLocation = accessDescription.getAccessLocation();

            String accessLocationStr = GeneralNameUtil.toString(accessLocation);

            sb.append(MessageFormat.format(res.getString("SubjectInformationAccess"), accessDesc));
            sb.append(NEWLINE);
            sb.append(INDENT);
            sb.append(MessageFormat.format(res.getString("AccessMethod"), accessMethodStr));
            sb.append(NEWLINE);
            sb.append(INDENT);
            sb.append(res.getString("AccessLocation"));
            sb.append(NEWLINE);
            sb.append(INDENT.toString(2));
            sb.append(accessLocationStr);
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getSubjectDirectoryAttributesStringValue(byte[] value) throws IOException {
        // @formatter:off
        /*
            SubjectDirectoryAttributes ::= ASN1Sequence SIZE (1..MAX) OF Attribute

            Attribute ::= ASN1Sequence
            {
                type AttributeType,
                values SET OF AttributeValue
            }

            RFC 3739: "Compliant implementations SHALL be able to interpret the following attributes:"
                DateOfBirth (1.3.6.1.5.5.7.9.1) ::= GeneralizedTime
                PlaceOfBirth (1.3.6.1.5.5.7.9.2) ::= DirectoryString
                Gender (1.3.6.1.5.5.7.9.3) ::= PrintableString (SIZE(1)) -- "M", "F", "m" or "f"
                CountryOfCitizenship (1.3.6.1.5.5.7.9.4) ::= PrintableString (SIZE (2)) -- ISO 3166 Country Code
                CountryOfResidence (1.3.6.1.5.5.7.9.5) ::= PrintableString (SIZE (2)) -- ISO 3166 Country Code
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        SubjectDirectoryAttributes subjectDirectoryAttributes = SubjectDirectoryAttributes.getInstance(value);

        for (Object attribute : subjectDirectoryAttributes.getAttributes()) {

            ASN1ObjectIdentifier attributeType = ((Attribute) attribute).getAttrType();
            AttributeTypeType att = AttributeTypeType.resolveOid(attributeType.getId());
            String attributeTypeStr = (att == AttributeTypeType.UNKNOWN) ? attributeType.getId() : att.friendly();

            ASN1Encodable[] attributeValues = ((Attribute) attribute).getAttributeValues();

            for (ASN1Encodable attributeValue : attributeValues) {

                String attributeValueStr = getAttributeValueString(attributeType, attributeValue);

                sb.append(MessageFormat.format(res.getString("genericTypeValueFormat"), attributeTypeStr, attributeValueStr));
                sb.append(NEWLINE);
            }
        }

        return sb.toString();
    }

    private static String getSubjectKeyIdentifierStringValue(byte[] value) {
        // @formatter:off
        /*
            SubjectKeyIdentifier ::= KeyIdentifier

            KeyIdentifier ::= OCTET STRING
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        SubjectKeyIdentifier subjectKeyIdentifier = SubjectKeyIdentifier.getInstance(value);

        // Get key identifier from octet string
        byte[] keyIdentifierBytes = subjectKeyIdentifier.getKeyIdentifier();

        sb.append(
                MessageFormat.format(res.getString("SubjectKeyIdentifier"), HexUtil.getHexString(keyIdentifierBytes)));
        sb.append(NEWLINE);

        return sb.toString();
    }

    private static String getAuthorityKeyIdentifierStringValue(byte[] value) throws IOException {
        // @formatter:off
        /*
            AuthorityKeyIdentifier ::= ASN1Sequence {
                keyIdentifier [0] KeyIdentifier OPTIONAL,
                authorityCertIssuer [1] GeneralNames OPTIONAL,
                authorityCertSerialNumber [2] CertificateSerialNumber OPTIONAL
            }

            KeyIdentifier ::= OCTET STRING

            GeneralNames ::= ASN1Sequence SIZE (1..MAX) OF GeneralName

            CertificateSerialNumber ::= ASN1Integer
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        AuthorityKeyIdentifier authorityKeyIdentifier = AuthorityKeyIdentifier.getInstance(value);

        byte[] keyIdentifier = authorityKeyIdentifier.getKeyIdentifierOctets();
        GeneralNames authorityCertIssuer = authorityKeyIdentifier.getAuthorityCertIssuer();
        BigInteger certificateSerialNumber = authorityKeyIdentifier.getAuthorityCertSerialNumber();

        if (keyIdentifier != null) { // Optional
            // Output as a hex string
            sb.append(
                    MessageFormat.format(res.getString("AuthorityKeyIdentifier"), HexUtil.getHexString(keyIdentifier)));
            sb.append(NEWLINE);
        }

        if (authorityCertIssuer != null) { // Optional
            sb.append(res.getString("CertificateIssuer"));
            sb.append(NEWLINE);

            for (GeneralName generalName : authorityCertIssuer.getNames()) {
                sb.append(INDENT);
                sb.append(GeneralNameUtil.toString(generalName));
                sb.append(NEWLINE);
            }
        }

        if (certificateSerialNumber != null) { // Optional
            // Output as an integer
            sb.append(MessageFormat.format(res.getString("CertificateSerialNumber"),
                                           HexUtil.getHexString(certificateSerialNumber)));
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getKeyUsageStringValue(byte[] value) throws IOException {
        // @formatter:off
        /*
            KeyUsage ::= BIT STRING {
                digitalSignature (0),
                nonRepudiation (1),
                keyEncipherment (2),
                dataEncipherment (3),
                keyAgreement (4),
                keyCertSign (5),
                cRLSign (6),
                encipherOnly (7),
                decipherOnly (8)
            }
         */
        // @formatter:on

        ASN1BitString keyUsage = ASN1BitString.getInstance(ASN1Primitive.fromByteArray(value));

        int keyUsages = keyUsage.intValue();

        StringBuilder sb = new StringBuilder();

        if (hasKeyUsage(keyUsages, KeyUsage.digitalSignature)) {
            sb.append(res.getString("DigitalSignatureKeyUsage"));
            sb.append(NEWLINE);
        }
        if (hasKeyUsage(keyUsages, KeyUsage.nonRepudiation)) {
            sb.append(res.getString("NonRepudiationKeyUsage"));
            sb.append(NEWLINE);
        }
        if (hasKeyUsage(keyUsages, KeyUsage.keyEncipherment)) {
            sb.append(res.getString("KeyEnciphermentKeyUsage"));
            sb.append(NEWLINE);
        }
        if (hasKeyUsage(keyUsages, KeyUsage.dataEncipherment)) {
            sb.append(res.getString("DataEnciphermentKeyUsage"));
            sb.append(NEWLINE);
        }
        if (hasKeyUsage(keyUsages, KeyUsage.keyAgreement)) {
            sb.append(res.getString("KeyAgreementKeyUsage"));
            sb.append(NEWLINE);
        }
        if (hasKeyUsage(keyUsages, KeyUsage.keyCertSign)) {
            sb.append(res.getString("KeyCertSignKeyUsage"));
            sb.append(NEWLINE);
        }
        if (hasKeyUsage(keyUsages, KeyUsage.cRLSign)) {
            sb.append(res.getString("CrlSignKeyUsage"));
            sb.append(NEWLINE);
        }
        if (hasKeyUsage(keyUsages, KeyUsage.encipherOnly)) {
            sb.append(res.getString("EncipherOnlyKeyUsage"));
            sb.append(NEWLINE);
        }
        if (hasKeyUsage(keyUsages, KeyUsage.decipherOnly)) {
            sb.append(res.getString("DecipherOnlyKeyUsage"));
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static boolean hasKeyUsage(int keyUsages, int keyUsage) {
        return (keyUsages & keyUsage) == keyUsage;
    }

    private static String getPrivateKeyUsagePeriodStringValue(byte[] value) {
        // @formatter:off
        /*
            PrivateKeyUsagePeriod ::= ASN1Sequence {
                notBefore [0] ASN1GeneralizedTime OPTIONAL,
                notAfter [1] ASN1GeneralizedTime OPTIONAL
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        PrivateKeyUsagePeriod privateKeyUsagePeriod = PrivateKeyUsagePeriod.getInstance(value);

        ASN1GeneralizedTime notBefore = privateKeyUsagePeriod.getNotBefore();
        ASN1GeneralizedTime notAfter = privateKeyUsagePeriod.getNotAfter();

        if (notBefore != null) {
            sb.append(MessageFormat.format(res.getString("NotBeforePrivateKeyUsagePeriod"),
                                           getGeneralizedTimeString(notBefore)));
        } else {
            sb.append(MessageFormat.format(res.getString("NotBeforePrivateKeyUsagePeriod"), res.getString("NoValue")));
        }
        sb.append(NEWLINE);

        if (notAfter != null) {
            sb.append(MessageFormat.format(res.getString("NotAfterPrivateKeyUsagePeriod"),
                                           getGeneralizedTimeString(notAfter)));
        } else {
            sb.append(MessageFormat.format(res.getString("NotAfterPrivateKeyUsagePeriod"), res.getString("NoValue")));
        }
        sb.append(NEWLINE);

        return sb.toString();
    }

    private static String getSubjectAlternativeNameStringValue(byte[] value) throws IOException {
        // @formatter:off
        /*
            SubjectAltName ::= GeneralNames

            GeneralNames ::= ASN1Sequence SIZE (1..MAX) OF GeneralName
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        GeneralNames subjectAltName = GeneralNames.getInstance(value);

        for (GeneralName generalName : subjectAltName.getNames()) {
            sb.append(GeneralNameUtil.toString(generalName));
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getIssuerAlternativeNameStringValue(byte[] value) throws IOException {
        // @formatter:off
        /*
            IssuerAltName ::= GeneralNames

            GeneralNames ::= ASN1Sequence SIZE (1..MAX) OF GeneralName
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        GeneralNames issuerAltName = GeneralNames.getInstance(value);

        for (GeneralName generalName : issuerAltName.getNames()) {
            sb.append(GeneralNameUtil.toString(generalName));
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getBasicConstraintsStringValue(byte[] value) {
        // @formatter:off
        /*
            BasicConstraints ::= ASN1Sequence {
                cA ASN1Boolean DEFAULT FALSE,
                pathLenConstraint ASN1Integer (0..MAX) OPTIONAL
            }
         */
        // @formatter:on

        /*
         * Getting the DEFAULT returns a false ASN1Boolean when no value present
         * which saves the bother of a null check
         */

        StringBuilder sb = new StringBuilder();

        BasicConstraints basicConstraints = BasicConstraints.getInstance(value);

        boolean ca = basicConstraints.isCA();
        BigInteger pathLenConstraint = basicConstraints.getPathLenConstraint();

        if (ca) {
            sb.append(res.getString("SubjectIsCa"));
            sb.append(NEWLINE);
        } else {
            sb.append(res.getString("SubjectIsNotCa"));
            sb.append(NEWLINE);
        }

        if (pathLenConstraint != null) {
            sb.append(MessageFormat.format(res.getString("PathLengthConstraint"), pathLenConstraint.intValue()));
            sb.append(NEWLINE);
        } else {
            sb.append(res.getString("NoPathLengthConstraint"));
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getCrlNumberStringValue(byte[] value) {

        /* CRLNumber ::= ASN1Integer (0..MAX) */

        StringBuilder sb = new StringBuilder();

        CRLNumber crlNumber = CRLNumber.getInstance(value);

        sb.append(HexUtil.getHexString(crlNumber.getCRLNumber()));
        sb.append(NEWLINE);

        return sb.toString();
    }

    private static String getReasonCodeStringValue(byte[] value) {
        // @formatter:off
        /*
            ReasonCode ::= { CRLReason }

            CRLReason ::= ASN1Enumerated {
                unspecified (0),
                keyCompromise (1),
                cACompromise (2),
                affiliationChanged (3),
                superseded (4),
                cessationOfOperation (5),
                certificateHold (6),
                removeFromCRL (8),
                privilegeWithdrawn (9),
                aACompromise (10)
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        CRLReason crlReason = CRLReason.getInstance(value);

        long crlReasonLong = crlReason.getValue().longValue();
        String text = res.getString("CrlReason." + crlReasonLong + ".text");

        sb.append(MessageFormat.format(res.getString("CrlReason.format"), text, crlReasonLong));

        sb.append(NEWLINE);

        return sb.toString();
    }

    private static String getHoldInstructionCodeStringValue(byte[] value) {

        /* HoldInstructionCode ::= OBJECT IDENTIFIER */

        StringBuilder sb = new StringBuilder();

        ASN1ObjectIdentifier holdInstructionCode = ASN1ObjectIdentifier.getInstance(value);
        HoldInstructionCodeType holdInstructionCodeType = HoldInstructionCodeType.resolveOid(
                holdInstructionCode.getId());

        if (holdInstructionCodeType != null) {
            sb.append(holdInstructionCodeType.friendly());
        } else {
            // Unrecognised Hold Instruction Code
            sb.append(ObjectIdUtil.toString(holdInstructionCode));
        }
        sb.append(NEWLINE);

        return sb.toString();
    }

    private static String getInvalidityDateStringValue(byte[] value) {

        /* InvalidityDate ::= ASN1GeneralizedTime */

        StringBuilder sb = new StringBuilder();

        ASN1GeneralizedTime invalidityDate = ASN1GeneralizedTime.getInstance(value);

        sb.append(getGeneralizedTimeString(invalidityDate));
        sb.append(NEWLINE);

        return sb.toString();
    }

    private static String getDeltaCrlIndicatorStringValue(byte[] value) {
        // @formatter:off
        /*
            deltaCRLIndicator EXTENSION ::= { SYNTAX BaseCRLNumber IDENTIFIED BY id-ce-deltaCRLIndicator }

            BaseCRLNumber ::= CRLNumber

            CRLNumber ::= ASN1Integer (0..MAX)
         */
        // @formatter:on

        CRLNumber crlNumber = CRLNumber.getInstance(value);
        BigInteger crlNum = crlNumber.getCRLNumber();

        return HexUtil.getHexString(crlNum) + NEWLINE;
    }

    private static String getIssuingDistributionPointStringValue(byte[] value) throws IOException {
        // @formatter:off
        /*
            IssuingDistributionPoint ::= ASN1Sequence {
                distributionPoint [0] DistributionPointName OPTIONAL,
                onlyContainsUserCerts [1] ASN1Boolean DEFAULT FALSE,
                onlyContainsCACerts [2] ASN1Boolean DEFAULT FALSE,
                onlySomeReasons [3] ReasonFlags OPTIONAL,
                indirectCRL [4] ASN1Boolean DEFAULT FALSE,
                onlyContainsAttributeCerts [5] ASN1Boolean DEFAULT FALSE
            }
         */
        // @formatter:on

        /*
         * Getting any DEFAULTS returns a false ASN1Boolean when no value
         * present which saves the bother of a null check
         */

        StringBuilder sb = new StringBuilder();

        IssuingDistributionPoint issuingDistributionPoint = IssuingDistributionPoint.getInstance(value);

        DistributionPointName distributionPointName = issuingDistributionPoint.getDistributionPoint();

        if (distributionPointName != null) { // Optional
            sb.append(getDistributionPointNameString(distributionPointName, ""));
        }

        boolean onlyContainsUserCerts = issuingDistributionPoint.onlyContainsUserCerts();
        sb.append(MessageFormat.format(res.getString("OnlyContainsUserCerts"), onlyContainsUserCerts));
        sb.append(NEWLINE);

        boolean onlyContainsCaCerts = issuingDistributionPoint.onlyContainsCACerts();
        sb.append(MessageFormat.format(res.getString("OnlyContainsCaCerts"), onlyContainsCaCerts));
        sb.append(NEWLINE);

        ReasonFlags onlySomeReasons = issuingDistributionPoint.getOnlySomeReasons();
        if (onlySomeReasons != null) {// Optional
            sb.append(res.getString("OnlySomeReasons"));
            sb.append(NEWLINE);

            String[] reasonFlags = getReasonFlagsStrings(onlySomeReasons);

            for (String reasonFlag : reasonFlags) {
                sb.append(INDENT);
                sb.append(reasonFlag);
                sb.append(NEWLINE);
            }
        }

        boolean indirectCrl = issuingDistributionPoint.isIndirectCRL();
        sb.append(MessageFormat.format(res.getString("IndirectCrl"), indirectCrl));
        sb.append(NEWLINE);

        boolean onlyContainsAttributeCerts = issuingDistributionPoint.onlyContainsAttributeCerts();
        sb.append(MessageFormat.format(res.getString("OnlyContainsAttributeCerts"), onlyContainsAttributeCerts));
        sb.append(NEWLINE);

        return sb.toString();
    }

    private static String getCertificateIssuerStringValue(byte[] value) throws IOException {
        // @formatter:off
        /*
            certificateIssuer ::= GeneralNames

            GeneralNames ::= ASN1Sequence SIZE (1..MAX) OF GeneralName
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        GeneralNames certificateIssuer = GeneralNames.getInstance(value);

        for (GeneralName generalName : certificateIssuer.getNames()) {
            sb.append(GeneralNameUtil.toString(generalName));
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getNameConstraintsStringValue(byte[] value) throws IOException {
        // @formatter:off
        /*
            NameConstraints ::= ASN1Sequence {
                permittedSubtrees [0]
                GeneralSubtrees OPTIONAL,
                excludedSubtrees [1] GeneralSubtrees OPTIONAL
            }

            GeneralSubtrees ::= ASN1Sequence SIZE (1..MAX) OF GeneralSubtree

            GeneralSubtree ::= ASN1Sequence {
                base GeneralName,
                minimum [0] BaseDistance DEFAULT nodistance,
                maximum [1] BaseDistance OPTIONAL
            }

            BaseDistance ::= ASN1Integer {nodistance(0) } (0..MAX)
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        NameConstraints nameConstraints = NameConstraints.getInstance(value);

        GeneralSubtrees permittedSubtrees = null;
        if (nameConstraints.getPermittedSubtrees() != null && nameConstraints.getPermittedSubtrees().length != 0) {
            permittedSubtrees = new GeneralSubtrees(nameConstraints.getPermittedSubtrees());
        }

        sb.append(res.getString("PermittedSubtrees"));

        if (permittedSubtrees == null) {
            sb.append(" ").append(res.getString("NoValue"));
            sb.append(NEWLINE);
        } else {
            sb.append(NEWLINE);

            int permitted = 0;

            for (GeneralSubtree permittedSubtree : permittedSubtrees.getGeneralSubtrees()) {
                permitted++;

                sb.append(INDENT);
                sb.append(MessageFormat.format(res.getString("PermittedSubtree"), permitted));
                sb.append(NEWLINE);

                sb.append(INDENT.toString(2));
                sb.append(res.getString("Base"));
                sb.append(NEWLINE);

                GeneralName base = permittedSubtree.getBase();

                sb.append(INDENT.toString(3));
                sb.append(GeneralNameUtil.toString(base));
                sb.append(NEWLINE);

                BigInteger minimum = permittedSubtree.getMinimum();
                int minimumInt = 0; // Default 'nodistance' value

                if (minimum != null) {
                    minimumInt = minimum.intValue();
                }

                sb.append(INDENT.toString(2));
                sb.append(MessageFormat.format(res.getString("Minimum"), minimumInt));
                sb.append(NEWLINE);

                BigInteger maximum = permittedSubtree.getMaximum();

                if (maximum != null) {
                    int maximumInt = maximum.intValue();

                    sb.append(INDENT.toString(2));
                    sb.append(MessageFormat.format(res.getString("Maximum"), maximumInt));
                    sb.append(NEWLINE);
                }
            }
        }

        GeneralSubtree[] excludedSubtreeArray = nameConstraints.getExcludedSubtrees();

        sb.append(res.getString("ExcludedSubtrees"));

        if (excludedSubtreeArray == null) { // Optional
            sb.append(" ").append(res.getString("NoValue"));
            sb.append(NEWLINE);
        } else {

            GeneralSubtrees excludedSubtrees = new GeneralSubtrees(excludedSubtreeArray);

            sb.append(NEWLINE);

            int excluded = 0;

            for (GeneralSubtree excludedSubtree : excludedSubtrees.getGeneralSubtrees()) {
                excluded++;

                sb.append(INDENT);
                sb.append(MessageFormat.format(res.getString("ExcludedSubtree"), excluded));
                sb.append(NEWLINE);

                sb.append(INDENT.toString(2));
                sb.append(res.getString("Base"));
                sb.append(NEWLINE);

                GeneralName base = excludedSubtree.getBase();

                sb.append(INDENT.toString(3));
                sb.append(GeneralNameUtil.toString(base));
                sb.append(NEWLINE);

                BigInteger minimum = excludedSubtree.getMinimum();
                int minimumInt = minimum.intValue();

                sb.append(INDENT.toString(2));
                sb.append(MessageFormat.format(res.getString("Minimum"), minimumInt));
                sb.append(NEWLINE);

                BigInteger maximum = excludedSubtree.getMaximum();

                if (maximum != null) {
                    int maximumInt = maximum.intValue();

                    sb.append(INDENT.toString(2));
                    sb.append(MessageFormat.format(res.getString("Maximum"), maximumInt));
                    sb.append(NEWLINE);
                }
            }
        }

        return sb.toString();
    }

    private static String getCrlDistributionPointsStringValue(byte[] value) throws IOException {
        // @formatter:off
        /*
            CRLDistPointSyntax ::= ASN1Sequence SIZE (1..MAX) OF DistributionPoint
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        CRLDistPoint crlDistributionPoints = CRLDistPoint.getInstance(value);

        int distPoint = 0;

        for (DistributionPoint distributionPoint : crlDistributionPoints.getDistributionPoints()) {
            distPoint++;

            sb.append(MessageFormat.format(res.getString("CrlDistributionPoint"), distPoint));
            sb.append(NEWLINE);

            sb.append(getDistributionPointString(distributionPoint, INDENT.toString(1)));
        }

        return sb.toString();
    }

    private static String getCertificatePoliciesStringValue(byte[] value) {
        // @formatter:off
        /*
            CertificatePolicies ::= ASN1Sequence SIZE (1..MAX) OF PolicyInformation

            PolicyInformation ::= ASN1Sequence
            {
                policyIdentifier CertPolicyId,
                policyQualifiers ASN1Sequence SIZE (1..MAX) OF PolicyQualifierInfo OPTIONAL
            }

            CertPolicyId ::= OBJECT IDENTIFIER

            PolicyQualifierInfo ::= ASN1Sequence
            {
                policyQualifierId PolicyQualifierId,
                qualifier ANY DEFINED BY policyQualifierId
            }

            PolicyQualifierId ::= OBJECT IDENTIFIER ( id-qt-cps | id-qt-unotice )

            Qualifier ::= CHOICE
            {
                cPSuri CPSuri,
                userNotice UserNotice
            }

            CPSuri ::= DERIA5String

            UserNotice ::= ASN1Sequence
            {
                noticeRef NoticeReference OPTIONAL,
                explicitText DisplayText OPTIONAL
            }

            NoticeReference ::= ASN1Sequence
            {
                organization DisplayText,
                noticeNumbers ASN1Sequence OF ASN1Integer
            }

            DisplayText ::= CHOICE
            {
                ia5String DERIA5String (SIZE (1..200)),
                visibleString VisibleString (SIZE (1..200)),
                bmpString BMPString (SIZE (1..200)),
                utf8String UTF8String (SIZE (1..200))
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        CertificatePolicies certificatePolicies = CertificatePolicies.getInstance(value);

        int certPolicy = 0;

        for (PolicyInformation policyInformation : certificatePolicies.getPolicyInformation()) {
            certPolicy++;

            sb.append(MessageFormat.format(res.getString("CertificatePolicy"), certPolicy));
            sb.append(NEWLINE);

            ASN1ObjectIdentifier policyIdentifier = policyInformation.getPolicyIdentifier();
            String policyIdentifierStr = ObjectIdUtil.toString(policyIdentifier);

            sb.append(INDENT);
            sb.append(MessageFormat.format(res.getString("PolicyIdentifier"), policyIdentifierStr));
            sb.append(NEWLINE);

            ASN1Sequence policyQualifiers = policyInformation.getPolicyQualifiers();

            if (policyQualifiers != null) { // Optional
                int policyQual = 0;

                for (ASN1Encodable policyQualifier : policyQualifiers.toArray()) {

                    ASN1Sequence policyQualifierInfo = (ASN1Sequence) policyQualifier;

                    sb.append(INDENT.toString(1));
                    sb.append(MessageFormat.format(res.getString("PolicyQualifierInformation"), certPolicy,
                                                   ++policyQual));
                    sb.append(NEWLINE);

                    ASN1ObjectIdentifier policyQualifierId = (ASN1ObjectIdentifier) policyQualifierInfo.getObjectAt(0);

                    CertificatePolicyQualifierType certificatePolicyQualifierType =
                            CertificatePolicyQualifierType.resolveOid(
                            policyQualifierId.getId());

                    if (certificatePolicyQualifierType != null) {
                        sb.append(INDENT.toString(2));
                        sb.append(certificatePolicyQualifierType.friendly());
                        sb.append(NEWLINE);

                        if (certificatePolicyQualifierType == PKIX_CPS_POINTER_QUALIFIER) {
                            DERIA5String cpsPointer = (DERIA5String) policyQualifierInfo.getObjectAt(1);

                            sb.append(INDENT.toString(2));
                            sb.append(MessageFormat.format(res.getString("CpsPointer"),
                                                           "<a href=\"" + cpsPointer + "\">" + cpsPointer + "</a>"));
                            sb.append(NEWLINE);
                        } else if (certificatePolicyQualifierType == PKIX_USER_NOTICE_QUALIFIER) {
                            ASN1Encodable userNoticeObj = policyQualifierInfo.getObjectAt(1);

                            UserNotice userNotice = UserNotice.getInstance(userNoticeObj);

                            sb.append(INDENT.toString(2));
                            sb.append(res.getString("UserNotice"));
                            sb.append(NEWLINE);

                            NoticeReference noticeReference = userNotice.getNoticeRef();

                            DisplayText explicitText = userNotice.getExplicitText();

                            if (noticeReference != null) { // Optional
                                sb.append(INDENT.toString(3));
                                sb.append(res.getString("NoticeReference"));
                                sb.append(NEWLINE);

                                DisplayText organization = noticeReference.getOrganization();
                                String organizationString = organization.getString();

                                sb.append(INDENT.toString(4));
                                sb.append(MessageFormat.format(res.getString("Organization"), organizationString));
                                sb.append(NEWLINE);

                                ASN1Integer[] noticeNumbers = noticeReference.getNoticeNumbers();

                                StringBuilder sbNoticeNumbers = new StringBuilder();
                                for (ASN1Integer noticeNumber : noticeNumbers) {
                                    sbNoticeNumbers.append(noticeNumber.getValue().intValue());
                                    sbNoticeNumbers.append(", ");
                                }
                                sbNoticeNumbers.setLength(sbNoticeNumbers.length() - 2);

                                sb.append(INDENT.toString(4));
                                sb.append(MessageFormat.format(res.getString("NoticeNumbers"),
                                                               sbNoticeNumbers.toString()));
                                sb.append(NEWLINE);
                            }

                            if (explicitText != null) { // Optional
                                String explicitTextString = explicitText.getString();

                                sb.append(INDENT.toString(3));
                                sb.append(MessageFormat.format(res.getString("ExplicitText"), explicitTextString));
                                sb.append(NEWLINE);
                            }
                        }
                    }
                }
            }
        }

        return sb.toString();
    }

    private static String getPolicyMappingsStringValue(byte[] value) {
        // @formatter:off
        /*
            PolicyMappings ::= ASN1Sequence SIZE (1..MAX) OF PolicyMappings

            PolicyMappings ::= ASN1Sequence {
                issuerDomainPolicy CertPolicyId,
                subjectDomainPolicy CertPolicyId
            }

            CertPolicyId ::= OBJECT IDENTIFIER
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        PolicyMappings policyMappings = PolicyMappings.getInstance(value);
        ASN1Sequence policyMappingsSeq = (ASN1Sequence) policyMappings.toASN1Primitive();

        int polMap = 0;

        for (ASN1Encodable policyMapping : policyMappingsSeq.toArray()) {

            ASN1Sequence policyMappingSeq = ASN1Sequence.getInstance(policyMapping.toASN1Primitive());
            polMap++;

            sb.append(MessageFormat.format(res.getString("PolicyMapping"), polMap));
            sb.append(NEWLINE);

            ASN1ObjectIdentifier issuerDomainPolicy = (ASN1ObjectIdentifier) policyMappingSeq.getObjectAt(0);
            ASN1ObjectIdentifier subjectDomainPolicy = (ASN1ObjectIdentifier) policyMappingSeq.getObjectAt(1);

            sb.append(INDENT);
            sb.append(MessageFormat.format(res.getString("IssuerDomainPolicy"),
                                           ObjectIdUtil.toString(issuerDomainPolicy)));
            sb.append(NEWLINE);

            sb.append(INDENT);
            sb.append(MessageFormat.format(res.getString("SubjectDomainPolicy"),
                                           ObjectIdUtil.toString(subjectDomainPolicy)));
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getPolicyConstraintsStringValue(byte[] value) {
        // @formatter:off
        /*
            PolicyConstraints ::= ASN1Sequence {
                requireExplicitPolicy [0] SkipCerts OPTIONAL,
                inhibitPolicyMapping [1] SkipCerts OPTIONAL
            }

            SkipCerts ::= ASN1Integer (0..MAX)
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        PolicyConstraints policyConstraints = PolicyConstraints.getInstance(value);

        BigInteger requireExplicitPolicy = policyConstraints.getRequireExplicitPolicyMapping();
        BigInteger inhibitPolicyMapping = policyConstraints.getInhibitPolicyMapping();

        if (requireExplicitPolicy != null) { // Optional
            sb.append(MessageFormat.format(res.getString("RequireExplicitPolicy"), requireExplicitPolicy));
            sb.append(NEWLINE);
        }

        if (inhibitPolicyMapping != null) { // Optional
            sb.append(MessageFormat.format(res.getString("InhibitPolicyMapping"), inhibitPolicyMapping));
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getExtendedKeyUsageStringValue(byte[] value) {
        // @formatter:off
        /*
            ExtendedKeyUsage ::= ASN1Sequence SIZE (1..MAX) OF KeyPurposeId

            KeyPurposeId ::= OBJECT IDENTIFIER
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        ExtendedKeyUsage extendedKeyUsage = ExtendedKeyUsage.getInstance(value);

        for (KeyPurposeId keyPurposeId : extendedKeyUsage.getUsages()) {

            ExtendedKeyUsageType type = ExtendedKeyUsageType.resolveOid(keyPurposeId.getId());

            if (type != null) {
                sb.append(type.friendly());
            } else {
                // Unrecognised key purpose ID
                sb.append(ObjectIdUtil.toString(keyPurposeId.toOID()));
            }

            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getFreshestCrlStringValue(byte[] value) throws IOException {
        // @formatter:off
        /*
            FreshestCRL ::= CRLDistributionPoints

            CRLDistributionPoints ::= ASN1Sequence SIZE (1..MAX) OF DistributionPoint
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        CRLDistributionPoints freshestCRL = CRLDistributionPoints.getInstance(value);

        int distPoint = 0;

        for (DistributionPoint distributionPoint : freshestCRL.getDistributionPointList()) {
            distPoint++;

            sb.append(MessageFormat.format(res.getString("FreshestCrlDistributionPoint"), distPoint));
            sb.append(NEWLINE);

            sb.append(getDistributionPointString(distributionPoint, INDENT.toString(1)));
        }

        return sb.toString();
    }

    private static String getInhibitAnyPolicyStringValue(byte[] value) {
        // @formatter:off
        /*
            InhibitAnyPolicy ::= SkipCerts

            SkipCerts ::= ASN1Integer (0..MAX)
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        InhibitAnyPolicy inhibitAnyPolicy = InhibitAnyPolicy.getInstance(value);

        int skipCerts = inhibitAnyPolicy.getSkipCerts();

        sb.append(MessageFormat.format(res.getString("InhibitAnyPolicy"), skipCerts));
        sb.append(NEWLINE);

        return sb.toString();
    }

    private static String getNetscapeCertificateTypeStringValue(byte[] value) throws IOException {
        // @formatter:off
        /*
            NetscapeCertType ::= BIT STRING {
                sslClient (0),
                sslServer (1),
                smime (2),
                objectSigning (3),
                reserved (4),
                sslCA (5),
                smimeCA (6),
                objectSigningCA (7)
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        @SuppressWarnings("resource") // we have a ByteArrayInputStream here which does not need to be closed
        ASN1BitString netscapeCertType = ASN1BitString.getInstance(new ASN1InputStream(value).readObject());

        int netscapeCertTypes = netscapeCertType.intValue();

        if (isCertType(netscapeCertTypes, NetscapeCertType.sslClient)) {
            sb.append(res.getString("SslClientNetscapeCertificateType"));
            sb.append(NEWLINE);
        }

        if (isCertType(netscapeCertTypes, NetscapeCertType.sslServer)) {
            sb.append(res.getString("SslServerNetscapeCertificateType"));
            sb.append(NEWLINE);
        }

        if (isCertType(netscapeCertTypes, NetscapeCertType.smime)) {
            sb.append(res.getString("SmimeNetscapeCertificateType"));
            sb.append(NEWLINE);
        }

        if (isCertType(netscapeCertTypes, NetscapeCertType.objectSigning)) {
            sb.append(res.getString("ObjectSigningNetscapeCertificateType"));
            sb.append(NEWLINE);
        }

        if (isCertType(netscapeCertTypes, NetscapeCertType.reserved)) {
            sb.append(res.getString("ReservedNetscapeCertificateType"));
            sb.append(NEWLINE);
        }

        if (isCertType(netscapeCertTypes, NetscapeCertType.sslCA)) {
            sb.append(res.getString("SslCaNetscapeCertificateType"));
            sb.append(NEWLINE);
        }

        if (isCertType(netscapeCertTypes, NetscapeCertType.smimeCA)) {
            sb.append(res.getString("SmimeCaNetscapeCertificateType"));
            sb.append(NEWLINE);
        }

        if (isCertType(netscapeCertTypes, NetscapeCertType.objectSigningCA)) {
            sb.append(res.getString("ObjectSigningCaNetscapeCertificateType"));
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static boolean isCertType(int netscapeCertTypes, int certType) {
        return (netscapeCertTypes & certType) == certType;
    }

    private static String getNetscapeBaseUrlStringValue(byte[] value) {
        /* NetscapeBaseUrl ::= DERIA5String */
        return getIA5String(value) + NEWLINE;
    }

    private static String getNetscapeRevocationUrlStringValue(byte[] value) {
        /* NetscapeRevocationUrl ::= DERIA5String */
        return getIA5String(value) + NEWLINE;
    }

    private static String getNetscapeCaRevocationUrlStringValue(byte[] value) {
        /* NetscapeCARevocationUrl ::= DERIA5String */
        return getIA5String(value) + NEWLINE;
    }

    private static String getNetscapeCertificateRenewalStringValue(byte[] value) {
        /* NetscapeCertRenewalUrl ::= DERIA5String */
        return getIA5String(value) + NEWLINE;
    }

    private static String getNetscapeCaPolicyUrlStringValue(byte[] value) {
        /* NetscapeCAPolicyUrl ::= DERIA5String */
        return getIA5String(value) + NEWLINE;
    }

    private static String getNetscapeSslServerNameStringValue(byte[] value) {
        /* NetscapeSslServerName ::= DERIA5String */
        return getIA5String(value) + NEWLINE;
    }

    private static String getNetscapeCommentStringValue(byte[] value) {
        /* NetscapeComment ::= DERIA5String */
        return getIA5String(value) + NEWLINE;
    }

    private static String getDistributionPointString(DistributionPoint distributionPoint, String baseIndent)
            throws IOException {
        // @formatter:off
        /*
            DistributionPoint ::= ASN1Sequence {
                distributionPoint [0] DistributionPointName OPTIONAL,
                reasons [1] ReasonFlags OPTIONAL,
                cRLIssuer [2] GeneralNames OPTIONAL
            }

            GeneralNames ::= ASN1Sequence SIZE (1..MAX) OF GeneralName
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        DistributionPointName distributionPointName = distributionPoint.getDistributionPoint();
        ReasonFlags reasons = distributionPoint.getReasons();
        GeneralNames crlIssuer = distributionPoint.getCRLIssuer();

        if (distributionPointName != null) { // Optional
            sb.append(getDistributionPointNameString(distributionPointName, baseIndent));
        }

        if (reasons != null) { // Optional
            sb.append(baseIndent);
            sb.append(res.getString("DistributionPointReasons"));
            sb.append(NEWLINE);

            String[] reasonFlags = getReasonFlagsStrings(reasons);

            for (String reasonFlag : reasonFlags) {
                sb.append(baseIndent);
                sb.append(INDENT);
                sb.append(reasonFlag);
                sb.append(NEWLINE);
            }
        }

        if (crlIssuer != null) { // Optional
            sb.append(baseIndent);
            sb.append(res.getString("DistributionPointCrlIssuer"));
            sb.append(NEWLINE);

            for (GeneralName generalName : crlIssuer.getNames()) {
                sb.append(baseIndent);
                sb.append(INDENT);
                sb.append(GeneralNameUtil.toString(generalName));
                sb.append(NEWLINE);
            }
        }

        return sb.toString();
    }

    private static String getDistributionPointNameString(DistributionPointName distributionPointName, String baseIndent)
            throws IOException {
        // @formatter:off
        /*
            DistributionPointName ::= CHOICE {
                fullname [0] GeneralNames,
                nameRelativeToCRLIssuer [1] RelativeDistinguishedName
            }

            RelativeDistinguishedName ::= SET SIZE (1 .. MAX) OF AttributeTypeAndValue

            AttributeTypeAndValue ::= ASN1Sequence {
                type AttributeType,
                value AttributeValue
            }
         */
        // @formatter: on

        StringBuilder sb = new StringBuilder();

        sb.append(baseIndent);
        sb.append(res.getString("DistributionPointName"));
        sb.append(NEWLINE);

        if (distributionPointName.getType() == DistributionPointName.FULL_NAME) {
            sb.append(baseIndent);
            sb.append(INDENT);
            sb.append(res.getString("DistributionPointFullName"));
            sb.append(NEWLINE);

            GeneralNames generalNames = GeneralNames.getInstance(distributionPointName.getName());

            for (GeneralName generalName : generalNames.getNames()) {
                sb.append(baseIndent);
                sb.append(INDENT.toString(2));
                sb.append(GeneralNameUtil.toString(generalName));
                sb.append(NEWLINE);
            }
        } else {
            // DistributionPointName.TAG_NAMERELATIVETOCRLISSUER
            sb.append(baseIndent);
            sb.append(INDENT);
            sb.append(res.getString("DistributionPointNameRelativeToCrlIssuer"));
            sb.append(NEWLINE);

            RDN rdn = RDN.getInstance(distributionPointName.getName());

            for (AttributeTypeAndValue attributeTypeAndValue : rdn.getTypesAndValues()) {
                ASN1ObjectIdentifier attributeType = attributeTypeAndValue.getType();
                ASN1Encodable attributeValue = attributeTypeAndValue.getValue();

                String attributeTypeStr = getAttributeTypeString(attributeType);
                String attributeValueStr = getAttributeValueString(attributeType, attributeValue);

                sb.append(baseIndent);
                sb.append(INDENT.toString(2));
                sb.append(MessageFormat.format(res.getString("genericTypeValueFormat"), attributeTypeStr, attributeValueStr));
                sb.append(NEWLINE);
            }
        }

        return sb.toString();
    }

    private static String[] getReasonFlagsStrings(ReasonFlags reasonFlags)  {
        // @formatter:off
        /*
            ReasonFlags ::= BIT STRING {
                unused(0),
                keyCompromise(1),
                cACompromise(2),
                affiliationChanged(3),
                superseded(4),
                cessationOfOperation(5),
                certificateHold(6),
                privilegeWithdrawn(7),
                aACompromise(8)
            }
         */
        // @formatter:on

        List<String> reasonFlagsList = new ArrayList<>();

        DERBitString reasonFlagsBitString = (DERBitString) reasonFlags.toASN1Primitive();

        int reasonFlagsInt = reasonFlagsBitString.intValue();

        // Go through bit string adding reason flags found to be true
        if (hasReasonFlag(reasonFlagsInt, ReasonFlags.unused)) {
            reasonFlagsList.add(res.getString("UnusedReasonFlag"));
        }
        if (hasReasonFlag(reasonFlagsInt, ReasonFlags.keyCompromise)) {
            reasonFlagsList.add(res.getString("KeyCompromiseReasonFlag"));
        }
        if (hasReasonFlag(reasonFlagsInt, ReasonFlags.cACompromise)) {
            reasonFlagsList.add(res.getString("CaCompromiseReasonFlag"));
        }
        if (hasReasonFlag(reasonFlagsInt, ReasonFlags.affiliationChanged)) {
            reasonFlagsList.add(res.getString("AffiliationChangedReasonFlag"));
        }
        if (hasReasonFlag(reasonFlagsInt, ReasonFlags.superseded)) {
            reasonFlagsList.add(res.getString("SupersededReasonFlag"));
        }
        if (hasReasonFlag(reasonFlagsInt, ReasonFlags.cessationOfOperation)) {
            reasonFlagsList.add(res.getString("CessationOfOperationReasonFlag"));
        }
        if (hasReasonFlag(reasonFlagsInt, ReasonFlags.certificateHold)) {
            reasonFlagsList.add(res.getString("CertificateHoldReasonFlag"));
        }
        if (hasReasonFlag(reasonFlagsInt, ReasonFlags.privilegeWithdrawn)) {
            reasonFlagsList.add(res.getString("PrivilegeWithdrawnReasonFlag"));
        }
        if (hasReasonFlag(reasonFlagsInt, ReasonFlags.aACompromise)) {
            reasonFlagsList.add(res.getString("AaCompromiseReasonFlag"));
        }

        return reasonFlagsList.toArray(String[]::new);
    }

    private static boolean hasReasonFlag(int reasonFlags, int reasonFlag) {
        return (reasonFlags & reasonFlag) == reasonFlag;
    }

    private static String getAttributeTypeString(ASN1ObjectIdentifier oid) {

        /* AttributeType ::= OBJECT IDENTIFIER */

        AttributeTypeType attributeTypeType = AttributeTypeType.resolveOid(oid.getId());

        if (attributeTypeType != null) {
            return attributeTypeType.friendly();
        }
        // Attribute type not recognized - return formatted OID string
        else {
            return ObjectIdUtil.toString(oid);
        }
    }

    private static String getAttributeValueString(ASN1ObjectIdentifier attributeType, ASN1Encodable attributeValue)
            throws IOException {

        /* AttributeValue ::= ANY  */

        // Get value string for recognized attribute types
        AttributeTypeType attributeTypeType = AttributeTypeType.resolveOid(attributeType.getId());

        switch (attributeTypeType) {
        case DATE_OF_BIRTH:
            return getGeneralizedTimeString(ASN1GeneralizedTime.getInstance(attributeValue));
        case SERIAL_NUMBER:
        case UNSTRUCTURED_ADDRESS:
        case COUNTRY_NAME:
        case GENDER:
        case COUNTRY_OF_CITIZENSHIP:
        case COUNTRY_OF_RESIDENCE:
            return ASN1PrintableString.getInstance(attributeValue).getString();
        case COMMON_NAME:
        case LOCALITY_NAME:
        case STATE_NAME:
        case STREET_ADDRESS:
        case ORGANIZATION_NAME:
        case ORGANIZATIONAL_UNIT:
        case TITLE:
        case USER_ID:
        case PLACE_OF_BIRTH:
            return DirectoryString.getInstance(attributeValue).getString();
        case MAIL:
        case EMAIL_ADDRESS:
        case UNSTRUCTURED_NAME:
        case DOMAIN_COMPONENT:
            return getIA5String(attributeValue);
        default:
            // Attribute type not recognized - return hex string for value
            return HexUtil.getHexString(attributeValue.toASN1Primitive().getEncoded());
        }
    }

    private static String getGeneralizedTimeString(ASN1GeneralizedTime asn1GeneralizedTime) {
        try {
            return StringUtils.formatDate(asn1GeneralizedTime.getDate());
        } catch (ParseException e) {
            throw new IllegalArgumentException("Cannot parse date");
        }
    }

    private static String getUtcTimeString(ASN1UTCTime asn1UTCTime) {
        try {
            return StringUtils.formatDate(asn1UTCTime.getDate());
        } catch (ParseException e) {
            throw new IllegalArgumentException("Cannot parse date");
        }
    }

    private static String getBiometricInfoStringValue(byte[] octets) {

        // @formatter:off
        /*
            BiometricSyntax ::= SEQUENCE OF BiometricData
            BiometricData ::= SEQUENCE
            {
                typeOfBiometricData TypeOfBiometricData,
                hashAlgorithm AlgorithmIdentifier,
                biometricDataHash OCTET STRING,
                sourceDataUri IA5String OPTIONAL
            }
            TypeOfBiometricData ::= CHOICE
            {
                predefinedBiometricType PredefinedBiometricType,
                biometricDataId OBJECT IDENTIIFER
            }
            PredefinedBiometricType ::= INTEGER
            {
                picture(0),
                handwritten-signature(1)
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();
        int biometricDataNr = 0;

        ASN1Sequence asn1Sequence = ASN1Sequence.getInstance(octets);

        for (ASN1Encodable asn1Encodable : asn1Sequence.toArray()) {
            BiometricData biometricData = BiometricData.getInstance(asn1Encodable);
            TypeOfBiometricData typeOfBiometricData = biometricData.getTypeOfBiometricData();
            AlgorithmIdentifier hashAlgorithm = biometricData.getHashAlgorithm();
            ASN1OctetString biometricDataHash = biometricData.getBiometricDataHash();
            ASN1IA5String sourceDataUri = biometricData.getSourceDataUriIA5();

            sb.append(MessageFormat.format(res.getString("BiometricInfo.BiometricData"), biometricDataNr));
            sb.append(NEWLINE);

            sb.append(INDENT);
            if (typeOfBiometricData.isPredefined()) {
                int type = typeOfBiometricData.getPredefinedBiometricType();
                sb.append(MessageFormat.format(res.getString("BiometricInfo.TypeOfBiometricData"), type));
            } else {
                String biometricDataOid = typeOfBiometricData.getBiometricDataOid().getId();
                sb.append(MessageFormat.format(res.getString("BiometricInfo.TypeOfBiometricData"), biometricDataOid));
            }
            sb.append(NEWLINE);

            sb.append(INDENT);
            sb.append(MessageFormat.format(res.getString("BiometricInfo.HashAlgorithm"),
                                           hashAlgorithm.getAlgorithm().getId()));
            sb.append(NEWLINE);

            sb.append(INDENT);
            sb.append(MessageFormat.format(res.getString("BiometricInfo.BiometricDataHash"),
                                           HexUtil.getHexString(biometricDataHash.getOctets())));
            sb.append(NEWLINE);

            if (sourceDataUri != null) { // optional
                sb.append(INDENT);
                sb.append(MessageFormat.format(res.getString("BiometricInfo.SourceDataUri"), sourceDataUri.toString()));
                sb.append(NEWLINE);
            }
        }

        return sb.toString();
    }

    private static String getQcStatementsStringValue(byte[] octets) throws IOException {

        // @formatter:off
        /*
            QCStatements ::= SEQUENCE OF QSStatement
            QSStatement ::= SEQUENCE
            {
                statementId OBJECT IDENTIFIER,
                statementInfo ANY DEFINED BY statementId OPTIONAL
            }
            QcEuLimitValue ::= MonetaryValue
            QcRetentionPeriod ::= INTEGER
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        int qcStatementNr = 0;

        ASN1Sequence qcStatements = ASN1Sequence.getInstance(octets);
        for (ASN1Encodable asn1Encodable : qcStatements.toArray()) {
            QCStatement qcStatement = QCStatement.getInstance(asn1Encodable);
            ASN1ObjectIdentifier statementId = qcStatement.getStatementId();
            ASN1Encodable statementInfo = qcStatement.getStatementInfo();

            sb.append(MessageFormat.format(res.getString("QCStatement.QCStatement"), ++qcStatementNr));
            sb.append(NEWLINE);

            sb.append(INDENT);
            QcStatementType qcStatementType = QcStatementType.resolveOid(statementId.getId());
            switch (qcStatementType) {
            case QC_SYNTAX_V1:
            case QC_SYNTAX_V2:
                SemanticsInformation semanticsInfo = SemanticsInformation.getInstance(statementInfo);
                sb.append(getSemanticInformationValueString(qcStatementType, semanticsInfo));
                break;
            case QC_COMPLIANCE:
                // no statementInfo
                sb.append(res.getString(QcStatementType.QC_COMPLIANCE.getResKey()));
                break;
            case QC_EU_LIMIT_VALUE:
                sb.append(res.getString(QcStatementType.QC_EU_LIMIT_VALUE.getResKey()));
                sb.append(getMonetaryValueStringValue(statementInfo));
                break;
            case QC_RETENTION_PERIOD:
                ASN1Integer asn1Integer = ASN1Integer.getInstance(statementInfo);
                sb.append(MessageFormat.format(res.getString(QcStatementType.QC_RETENTION_PERIOD.getResKey()),
                                               asn1Integer.getValue().toString()));
                break;
            case QC_SSCD:
                // no statementInfo
                sb.append(res.getString(QcStatementType.QC_SSCD.getResKey()));
                break;
            case QC_PDS:
                ASN1Sequence pdsLocations = ASN1Sequence.getInstance(statementInfo);
                sb.append(res.getString(QcStatementType.QC_PDS.getResKey()));
                for (ASN1Encodable pdsLoc : pdsLocations) {
                    sb.append(NEWLINE);
                    sb.append(INDENT.toString(2));
                    DLSequence pds = (DLSequence) pdsLoc;
                    sb.append(MessageFormat.format(res.getString("QCPDS.locations"), pds.getObjectAt(1),
                                                   pds.getObjectAt(0)));
                }
                break;
            case QC_TYPE:
                sb.append(res.getString(QcStatementType.QC_TYPE.getResKey()));
                ASN1Sequence qcTypes = ASN1Sequence.getInstance(statementInfo);
                for (ASN1Encodable type : qcTypes) {
                    sb.append(NEWLINE);
                    sb.append(INDENT.toString(2));
                    sb.append(ObjectIdUtil.toString((ASN1ObjectIdentifier) type));
                }
                break;
            default:
                // unknown statement type
                sb.append(ObjectIdUtil.toString(statementId));
                if (statementInfo != null) {
                    sb.append(NEWLINE);
                    sb.append(INDENT.toString(2));
                    sb.append(statementInfo);
                }
            }
            sb.append(NEWLINE);
        }

        return sb.toString();

    }

    private static String getSemanticInformationValueString(QcStatementType qcStatementType, SemanticsInformation semanticsInfo)
            throws IOException {

        // @formatter:off
        /*
            SemanticsInformation ::= SEQUENCE
            {
                semanticsIdentifier OBJECT IDENTIFIER OPTIONAL,
                nameRegistrationAuthorities NameRegistrationAuthorities OPTIONAL
            }
            NameRegistrationAuthorities ::= SEQUENCE SIZE(1..MAX) OF GeneralName
         */
        // @formatter:on

        ASN1ObjectIdentifier semanticsIdentifier = semanticsInfo.getSemanticsIdentifier();
        GeneralName[] nameRegistrationAuthorities = semanticsInfo.getNameRegistrationAuthorities();

        StringBuilder sb = new StringBuilder();

        if (qcStatementType == QcStatementType.QC_SYNTAX_V1) {
            sb.append(res.getString(QcStatementType.QC_SYNTAX_V1.getResKey()));
        } else {
            sb.append(res.getString(QcStatementType.QC_SYNTAX_V2.getResKey()));
        }

        if (semanticsIdentifier != null) {
            sb.append(NEWLINE);
            sb.append(INDENT.toString(2));
            sb.append(MessageFormat.format(res.getString("QCSyntax.SemanticsIdentifier"), semanticsIdentifier.getId()));
        }

        if (nameRegistrationAuthorities != null) {
            sb.append(NEWLINE);
            sb.append(INDENT.toString(2));
            sb.append(res.getString("QCSyntax.NameRegistrationAuthorities"));

            for (GeneralName nameRegistrationAuthority : nameRegistrationAuthorities) {
                sb.append(NEWLINE);
                sb.append(INDENT.toString(3));
                sb.append(GeneralNameUtil.toString(nameRegistrationAuthority));
            }
        }

        return sb.toString();
    }

    private static String getMonetaryValueStringValue(ASN1Encodable asn1Encodable) {

        // @formatter:off
        /*
            MonetaryValue ::= SEQUENCE
            {
                currency Iso4217CurrencyCode,
                amount INTEGER,
                exponent INTEGER
            }
            Iso4217CurrencyCode ::= CHOICE
            {
                alphabetic PrintableString,
                numeric INTEGER(1..999)
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        MonetaryValue monetaryValue = MonetaryValue.getInstance(asn1Encodable);
        BigInteger amount = monetaryValue.getAmount();
        Iso4217CurrencyCode currency = monetaryValue.getCurrency();
        BigInteger exponent = monetaryValue.getExponent();

        if (currency != null) {
            String currencyString = currency.isAlphabetic() ? currency.getAlphabetic() : "" + currency.getNumeric();
            sb.append(NEWLINE);
            sb.append(INDENT.toString(2));
            sb.append(MessageFormat.format(res.getString("QCEuLimitValue.Currency"), currencyString));
        }

        if (amount != null) {
            sb.append(NEWLINE);
            sb.append(INDENT.toString(2));
            sb.append(MessageFormat.format(res.getString("QCEuLimitValue.Amount"), amount.toString()));
        }

        if (exponent != null) {
            sb.append(NEWLINE);
            sb.append(INDENT.toString(2));
            sb.append(MessageFormat.format(res.getString("QCEuLimitValue.Exponent"), exponent.toString()));
        }

        return sb.toString();
    }

    private static String getOcspNoCheckStringValue() {

        /*  OCSPNoCheck ::= NULL */

        // we return the extension name as the value, because only its existence matters and 'NULL' might be confusing
        return res.getString("OCSPNoCheck");
    }

    private static String getAdmissionStringValue(byte[] octets) throws IOException {

        // @formatter:off
        /*
            AdmissionSyntax ::= SEQUENCE
            {
                admissionAuthority GeneralName OPTIONAL,
                contentsOfAdmissions SEQUENCE OF Admissions
            }
            Admissions ::= SEQUENCE
            {
                admissionAuthority [0] EXPLICIT GeneralName OPTIONAL
                namingAuthority [1] EXPLICIT NamingAuthority OPTIONAL
                professionInfos SEQUENCE OF ProfessionInfo
            }
            NamingAuthority ::= SEQUENCE
            {
                namingAuthorityId OBJECT IDENTIFIER OPTIONAL,
                namingAuthorityUrl IA5String OPTIONAL,
                namingAuthorityText DirectoryString(SIZE(1..128)) OPTIONAL
            }
            ProfessionInfo ::= SEQUENCE
            {
                namingAuthority [0] EXPLICIT NamingAuthority OPTIONAL,
                professionItems SEQUENCE OF DirectoryString (SIZE(1..128)),
                professionOIDs SEQUENCE OF OBJECT IDENTIFIER OPTIONAL,
                registrationNumber PrintableString(SIZE(1..128)) OPTIONAL,
                addProfessionInfo OCTET STRING OPTIONAL
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();
        int indentLevel = 1;

        AdmissionSyntax admissionSyntax = AdmissionSyntax.getInstance(ASN1Sequence.getInstance(octets));
        GeneralName admissionAuthority = admissionSyntax.getAdmissionAuthority();

        if (admissionAuthority != null) {
            sb.append(MessageFormat.format(res.getString("Admission.AdmissionAuthority"),
                                           GeneralNameUtil.toString(admissionAuthority)));
            sb.append(NEWLINE);
        }

        Admissions[] admissions = admissionSyntax.getContentsOfAdmissions();
        int admissionNr = 0;
        for (Admissions admission : admissions) {
            sb.append(MessageFormat.format(res.getString("Admission.Admission"), ++admissionNr));
            sb.append(NEWLINE);

            admissionAuthority = admission.getAdmissionAuthority();
            NamingAuthority namingAuthority = admission.getNamingAuthority();
            ProfessionInfo[] professionInfos = admission.getProfessionInfos();

            if (admissionAuthority != null) {
                sb.append(INDENT.toString(indentLevel));
                sb.append(MessageFormat.format(res.getString("Admission.AdmissionAuthority"),
                                               GeneralNameUtil.toString(admissionAuthority)));
                sb.append(NEWLINE);
            }

            if (namingAuthority != null) {
                sb.append(getNamingAuthorityStringValue(namingAuthority, indentLevel));
            }

            for (ProfessionInfo professionInfo : professionInfos) {

                namingAuthority = professionInfo.getNamingAuthority();
                ASN1ObjectIdentifier[] professionOIDs = professionInfo.getProfessionOIDs();
                String registrationNumber = professionInfo.getRegistrationNumber();
                ASN1OctetString addProfessionInfo = professionInfo.getAddProfessionInfo();

                sb.append(INDENT.toString(indentLevel));
                sb.append(res.getString("Admission.ProfessionInfo"));
                sb.append(NEWLINE);
                indentLevel++;

                if (namingAuthority != null) {
                    sb.append(getNamingAuthorityStringValue(namingAuthority, indentLevel));
                }

                DirectoryString[] professionItems = professionInfo.getProfessionItems();
                for (DirectoryString professionItem : professionItems) {
                    sb.append(INDENT.toString(indentLevel));
                    sb.append(
                            MessageFormat.format(res.getString("Admission.ProfessionItem"), professionItem.toString()));
                    sb.append(NEWLINE);
                }

                if (professionOIDs != null) {
                    for (ASN1ObjectIdentifier professionOID : professionOIDs) {
                        sb.append(INDENT.toString(indentLevel));
                        sb.append(
                                MessageFormat.format(res.getString("Admission.ProfessionOID"), professionOID.getId()));
                        sb.append(NEWLINE);
                    }
                }

                if (registrationNumber != null) {
                    sb.append(INDENT.toString(indentLevel));
                    sb.append(MessageFormat.format(res.getString("Admission.RegistrationNumber"), registrationNumber));
                    sb.append(NEWLINE);
                }

                if (addProfessionInfo != null) {
                    sb.append(INDENT.toString(indentLevel));
                    sb.append(MessageFormat.format(res.getString("Admission.AddProfessionInfo"),
                                                   HexUtil.getHexString(addProfessionInfo.getOctets())));
                    sb.append(NEWLINE);
                }

                indentLevel--;
            }
        }

        return sb.toString();
    }

    private static String getNamingAuthorityStringValue(NamingAuthority namingAuthority, int indentLevel) {

        // @formatter:off
        /*
            NamingAuthority ::= SEQUENCE
            {
                namingAuthorityId OBJECT IDENTIFIER OPTIONAL,
                namingAuthorityUrl IA5String OPTIONAL,
                namingAuthorityText DirectoryString(SIZE(1..128)) OPTIONAL
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        ASN1ObjectIdentifier namingAuthorityId = namingAuthority.getNamingAuthorityId();
        String namingAuthorityUrl = namingAuthority.getNamingAuthorityUrl();
        DirectoryString namingAuthorityText = namingAuthority.getNamingAuthorityText();

        if (namingAuthorityId != null) {
            sb.append(INDENT.toString(indentLevel));
            sb.append(MessageFormat.format(res.getString("Admission.NamingAuthorityOID"), namingAuthorityId.getId()));
            sb.append(NEWLINE);
        }

        if (namingAuthorityUrl != null) {
            sb.append(INDENT.toString(indentLevel));
            sb.append(MessageFormat.format(res.getString("Admission.NamingAuthorityURL"), namingAuthorityUrl));
            sb.append(NEWLINE);
        }

        if (namingAuthorityText != null) {
            sb.append(INDENT.toString(indentLevel));
            sb.append(MessageFormat.format(res.getString("Admission.NamingAuthorityText"),
                                           namingAuthorityText.toString()));
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getLiabilityLimitationFlagStringValue(byte[] octets) {

        /*  LiabilityLimitationFlagSyntax ::= BOOLEAN */

        ASN1Boolean asn1Boolean = ASN1Boolean.getInstance(octets);
        return asn1Boolean.toString();
    }

    private static String getDateOfCertGenStringValue(byte[] octets) {

        /*  DateOfCertGenSyntax ::= GeneralizedTime */

        ASN1GeneralizedTime dateOfCertGenSyntax = ASN1GeneralizedTime.getInstance(octets);
        return getGeneralizedTimeString(dateOfCertGenSyntax);
    }

    private static String getProcurationStringValue(byte[] octets) throws IOException {

        // @formatter:off
        /*
            ProcurationSyntax ::= SEQUENCE
            {
                country [1] EXPLICIT PrintableString(SIZE(2)) OPTIONAL,
                typeOfSubstitution [2] EXPLICIT DirectoryString(SIZE(1..128)) OPTIONAL,
                signingFor [3] EXPLICIT SigningFor
            }

            SigningFor ::= CHOICE
            {
                thirdPerson GeneralName,
                certRef IssuerSerial
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        ProcurationSyntax procurationSyntax = ProcurationSyntax.getInstance(octets);
        String country = procurationSyntax.getCountry();
        DirectoryString typeOfSubstitution = procurationSyntax.getTypeOfSubstitution();
        GeneralName thirdPerson = procurationSyntax.getThirdPerson();
        IssuerSerial certRef = procurationSyntax.getCertRef();

        if (country != null) {
            sb.append(MessageFormat.format(res.getString("Procuration.Country"), country));
            sb.append(NEWLINE);
        }

        if (typeOfSubstitution != null) {
            sb.append(MessageFormat.format(res.getString("Procuration.TypeOfSubstitution"),
                                           typeOfSubstitution.toString()));
            sb.append(NEWLINE);
        }

        if (thirdPerson != null) {
            sb.append(MessageFormat.format(res.getString("Procuration.ThirdPerson"),
                                           GeneralNameUtil.toString(thirdPerson)));
            sb.append(NEWLINE);
        }

        if (certRef != null) {
            sb.append(res.getString("Procuration.CertRef"));
            sb.append(NEWLINE);

            sb.append(INDENT);
            sb.append(res.getString("Procuration.CertRef.Issuer"));
            for (GeneralName generalName : certRef.getIssuer().getNames()) {
                sb.append(INDENT.toString(2));
                sb.append(GeneralNameUtil.toString(generalName));
                sb.append(NEWLINE);
            }
            sb.append(NEWLINE);

            sb.append(INDENT);
            sb.append(MessageFormat.format(res.getString("Procuration.CertRef.SN"),
                                           HexUtil.getHexString(certRef.getSerial().getValue())));
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getMonetaryLimitStringValue(byte[] octets) {

        // @formatter:off
        /*
            MonetaryLimitSyntax ::= SEQUENCE
            {
                currency PrintableString (SIZE(3)),
                amount INTEGER,
                exponent INTEGER
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        MonetaryLimit monetaryLimit = MonetaryLimit.getInstance(octets);
        String currency = monetaryLimit.getCurrency();
        BigInteger amount = monetaryLimit.getAmount();
        BigInteger exponent = monetaryLimit.getExponent();

        if (currency != null) {
            sb.append(MessageFormat.format(res.getString("MonetaryLimit.Currency"), currency));
            sb.append(NEWLINE);
        }

        if (amount != null) {
            sb.append(MessageFormat.format(res.getString("MonetaryLimit.Amount"), amount.toString()));
            sb.append(NEWLINE);
        }

        if (exponent != null) {
            sb.append(MessageFormat.format(res.getString("MonetaryLimit.Exponent"), exponent.toString()));
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getDeclarationOfMajorityStringValue(byte[] octets) {

        // @formatter:off
        /*
            DeclarationOfMajoritySyntax ::= CHOICE
            {
                notYoungerThan [0] IMPLICIT INTEGER,
                fullAgeAtCountry [1] IMPLICIT SEQUENCE {
                    fullAge BOOLEAN DEFAULT TRUE,
                    country PrintableString (SIZE(2))
                },
                dateOfBirth [2] IMPLICIT GeneralizedTime
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        DeclarationOfMajority declarationOfMajority = DeclarationOfMajority.getInstance(octets);
        int notYoungerThan = declarationOfMajority.notYoungerThan();
        ASN1Sequence fullAgeAtCountry = declarationOfMajority.fullAgeAtCountry();
        ASN1GeneralizedTime dateOfBirth = declarationOfMajority.getDateOfBirth();

        if (notYoungerThan != -1) {
            sb.append(MessageFormat.format(res.getString("DeclarationOfMajority.notYoungerThan"), notYoungerThan));
            sb.append(NEWLINE);
        }

        if (fullAgeAtCountry != null) {
            ASN1Boolean fullAge = ASN1Boolean.getInstance(fullAgeAtCountry.getObjectAt(0));
            ASN1PrintableString country = ASN1PrintableString.getInstance(fullAgeAtCountry.getObjectAt(1));

            sb.append(MessageFormat.format(res.getString("DeclarationOfMajority.fullAgeAtCountry"), country.toString(),
                                           fullAge.toString()));
            sb.append(NEWLINE);
        }

        if (dateOfBirth != null) {
            sb.append(MessageFormat.format(res.getString("DeclarationOfMajority.dateOfBirth"), dateOfBirth));
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getICCSNStringValue(byte[] octets) {

        /*  ICCSNSyntax ::= OCTET STRING (SIZE(8..20)) */

        return HexUtil.getHexString(octets);
    }

    private static String getRestrictionStringValue(byte[] octets) throws IOException {

        /*  RestrictionSyntax ::= DirectoryString (SIZE(1..1024)) */

        return DirectoryString.getInstance(ASN1Primitive.fromByteArray(octets)).toString();
    }

    private static String getAdditionalInformationStringValue(byte[] octets) throws IOException {

        /*  AdditionalInformationSyntax ::= DirectoryString (SIZE(1..2048)) */

        return DirectoryString.getInstance(ASN1Primitive.fromByteArray(octets)).toString();
    }

    private static String getValidityModelStringValue(byte[] octets) {

        // @formatter:off
        /*
            ValidityModel::= SEQUENCE
            {
                validityModelId OBJECT IDENTIFIER
                validityModelInfo ANY DEFINED BY validityModelId OPTIONAL
            }
         */
        // @formatter:on

        ASN1Sequence asn1Sequence = ASN1Sequence.getInstance(octets);
        ASN1ObjectIdentifier oid = ASN1ObjectIdentifier.getInstance(asn1Sequence.getObjectAt(0));
        ValidityModelType validityModel = ValidityModelType.resolveOid(oid.getId());

        return validityModel.friendly();
    }

    private static String getMsCertTypeStringValue(byte[] octets) {

        // @formatter:off
        /*
            Not much information available about that extension...

            06 09       ; OBJECT_ID (9 Bytes)
            |  2b 06 01 04 01 82 37 14  02
            |     ; 1.3.6.1.4.1.311.20.2 Certificate Template Name (Certificate Type)
            04 0a       ; OCTET_STRING (a Bytes)#
               1e 08 00 55 00 73 00 65  00 72                    ; ...U.s.e.r
         */
        // @formatter:on

        ASN1BMPString derbmpString = ASN1BMPString.getInstance(octets);

        return derbmpString.toString();
    }

    private static String getMsCaVersionStringValue(byte[] octets) {

        /*
            "The extension data is a DWORD value (encoded as X509_INTEGER in the extension);
            the low 16 bits are the certificate index, and the high 16 bits are the key index."
         */

        ASN1Integer asn1Integer = ASN1Integer.getInstance(octets);
        int version = asn1Integer.getValue().intValue();
        String certIndex = String.valueOf(version & 0xffff);
        String keyIndex = String.valueOf(version >> 16);

        String sb = MessageFormat.format(res.getString("MSCaVersion.CertIndex"), certIndex) +
                NEWLINE +
                MessageFormat.format(res.getString("MSCaVersion.KeyIndex"), keyIndex) +
                NEWLINE;

        return sb;
    }

    private static String getMsCrlNextPublishStringValue(byte[] octets) throws IOException {

        // @formatter:off
        /*
            ChoiceOfTime ::= CHOICE {
                utcTime         UTCTime,
                generalTime     GeneralizedTime
            }
         */
        // @formatter:on

        ASN1Primitive asn1Primitive = ASN1Primitive.fromByteArray(octets);
        if (asn1Primitive instanceof ASN1GeneralizedTime) {
            return getGeneralizedTimeString((ASN1GeneralizedTime) asn1Primitive);
        } else {
            return getUtcTimeString((ASN1UTCTime) asn1Primitive);
        }
    }

    private static String getMsCertificateTemplateStringValue(byte[] octets) {

        // @formatter:off
        /*
            CertificateTemplate ::= SEQUENCE
            {
                templateID              EncodedObjectID,
                templateMajorVersion    TemplateVersion,
                templateMinorVersion    TemplateVersion OPTIONAL
            }
            TemplateVersion ::= INTEGER (0..4294967295)
         */
        // @formatter:on

        ASN1Sequence asn1Sequence = ASN1Sequence.getInstance(octets);
        ASN1ObjectIdentifier templateID = (ASN1ObjectIdentifier) asn1Sequence.getObjectAt(0);
        ASN1Integer majorVersion = (ASN1Integer) asn1Sequence.getObjectAt(1);
        ASN1Integer minorVersion = (ASN1Integer) asn1Sequence.getObjectAt(2);

        StringBuilder sb = new StringBuilder();

        sb.append(MessageFormat.format(res.getString("MSCertificateTemplate.ID"), templateID.getId()));
        sb.append(NEWLINE);

        sb.append(MessageFormat.format(res.getString("MSCertificateTemplate.MajorVersion"), majorVersion));
        sb.append(NEWLINE);

        if (minorVersion != null) {
            sb.append(MessageFormat.format(res.getString("MSCertificateTemplate.MinorVersion"), minorVersion));
            sb.append(NEWLINE);
        }

        return sb.toString();
    }

    private static String getMsApplicationPoliciesStringValue(byte[] octets) {

        // @formatter:off
        /*
            MsApplicationPolicies ::= ASN1Sequence SIZE (1..MAX) OF PolicyInformation

            PolicyInformation ::= ASN1Sequence
            {
                policyIdentifier KeyPurposeId
            }

            KeyPurposeId ::= OBJECT IDENTIFIER
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        ASN1Sequence outerSeq = ASN1Sequence.getInstance(octets);

        for (ASN1Encodable innerEnc : outerSeq) {
            ASN1Sequence innerSeq = ASN1Sequence.getInstance(innerEnc);
            ASN1ObjectIdentifier oid = ASN1ObjectIdentifier.getInstance(innerSeq.getObjectAt(0));
            ExtendedKeyUsageType type = ExtendedKeyUsageType.resolveOid(oid.getId());

            if (type != null) {
                sb.append(type.friendly());
            } else {
                // Unrecognised key purpose ID
                sb.append(ObjectIdUtil.toString(oid));
            }
            sb.append(NEWLINE);
        }
        return sb.toString();
    }

    private static String getMsNtdsCaSecurityExtStringValue(byte[] octets) throws IOException {

        // @formatter:off
        /*
            Not much information available about that extension...

            SEQUENCE
            {
                TAGGED [0] IMPLICIT :
                    SEQUENCE
                    {
                        OBJECT IDENTIFIER=NtdsObjectSId (1.3.6.1.4.1.311.25.2.1)
                        TAGGED [0]:
                            OCTET STRING (L:46)=
                                53 2D 31 2D 35 2D 32 31  2D 31 31 31 31 31 31 31   S-1-5-21-1111111
                                31 31 31 2D 32 32 32 32  32 32 32 32 32 32 2D 33   111-2222222222-3
                                33 33 33 33 33 33 33 33  2D 34 34 34 34 34         33333333-44444
                    }
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();
        ASN1Sequence rootSeq = ASN1Sequence.getInstance(octets);
        for (Enumeration<?> e = rootSeq.getObjects(); e.hasMoreElements(); ) {
            Object element = e.nextElement();
            ASN1Sequence subSeq = null;

            // If the [first] element is a tagged object, parse with implicit = false
            if (element instanceof ASN1TaggedObject) {
                subSeq = ASN1Sequence.getInstance((ASN1TaggedObject) element, false);
            }
            // If the element is a SEQUENCE, use it directly
            else if (element instanceof ASN1Sequence) {
                subSeq = (ASN1Sequence) element;
            }

            if (subSeq != null) {
                sb.append(processMsNtdsCaSecurityExtSubSeq(subSeq));
            } else {
                sb.append(MessageFormat.format(res.getString("MSNtdsCaSecurityExt.Unexpected.Element.Warning"), element.getClass().getName())).append(NEWLINE);
            }
        }
        return sb.toString();
    }

    private static String processMsNtdsCaSecurityExtSubSeq(ASN1Sequence subSeq) throws IOException {

        StringBuilder sb = new StringBuilder();
        ASN1ObjectIdentifier typeId = ASN1ObjectIdentifier.getInstance(subSeq.getObjectAt(0));
        ASN1TaggedObject innerTagged = ASN1TaggedObject.getInstance(subSeq.getObjectAt(1));
        ASN1OctetString valueOctets;
        try {
            valueOctets = ASN1OctetString.getInstance(innerTagged, true); // explicit tagging
        } catch (IllegalArgumentException ex) {
            valueOctets = ASN1OctetString.getInstance(innerTagged, false); // fallback for implicit tagging
        }
        byte[] valueBytes = valueOctets.getOctets();

        MSNtdsCaSecurityExtType typeIdType = MSNtdsCaSecurityExtType.resolveOid(typeId.getId());
        String typeIdStr;

        if (typeIdType != null) {
            typeIdStr = typeIdType.friendly();
        } else {
            // Unrecognised Type OID
            typeIdStr = ObjectIdUtil.toString(typeId);
        }

        sb.append(MessageFormat.format(res.getString("MSNtdsCaSecurityExt.Type.ID"), typeIdStr));
        sb.append(NEWLINE);

        String valueStr = new String(valueBytes, StandardCharsets.UTF_8);
        if (!(valueStr.startsWith("S-")))
            valueStr = HexUtil.getHexClearDump(valueBytes);

        sb.append(MessageFormat.format(res.getString("MSNtdsCaSecurityExt.Value"), valueStr));
        sb.append(NEWLINE);
        sb.append(NEWLINE);

        return sb.toString();
    }

    // The Yubico PIV attestation extensions (except for the serial number) contain raw bytes instead of ASN.1

    private static String getYubicoPivFirmwareVersionStringValue(byte[] octets) throws IOException {
        if (octets.length != 3) {
            return HexUtil.getHexClearDump(octets);
        }

        String version = (octets[0] & 0xff) + "." + (octets[1] & 0xff) + "." + (octets[2] & 0xff);

        return MessageFormat.format(res.getString("YubicoPivFirmwareVersion.Value"), version);
    }

    private static String getYubicoPivSerialNumberStringValue(byte[] octets) {
        BigInteger serialNumber = ASN1Integer.getInstance(octets).getValue();

        // pass as string to avoid locale specific digit grouping
        return MessageFormat.format(res.getString("YubicoPivSerialNumber.Value"), serialNumber.toString());
    }

    private static String getYubicoPivPinTouchPolicyStringValue(byte[] octets) throws IOException {
        if (octets.length != 2) {
            return HexUtil.getHexClearDump(octets);
        }

        String pinPolicy;
        switch (octets[0]) {
        case 1:
            pinPolicy = res.getString("YubicoPivPolicy.Never");
            break;
        case 2:
            pinPolicy = res.getString("YubicoPivPolicy.OncePerSession");
            break;
        case 3:
            pinPolicy = res.getString("YubicoPivPolicy.Always");
            break;
        case 4:
            pinPolicy = res.getString("YubicoPivPolicy.MatchOnce");
            break;
        case 5:
            pinPolicy = res.getString("YubicoPivPolicy.MatchAlways");
            break;
        default:
            pinPolicy = getYubicoPivUnknownValue(octets[0]);
        }

        String touchPolicy;
        switch (octets[1]) {
        case 1:
            touchPolicy = res.getString("YubicoPivPolicy.Never");
            break;
        case 2:
            touchPolicy = res.getString("YubicoPivPolicy.Always");
            break;
        case 3:
            touchPolicy = res.getString("YubicoPivPolicy.Cached");
            break;
        default:
            touchPolicy = getYubicoPivUnknownValue(octets[1]);
        }

        return MessageFormat.format(res.getString("YubicoPivPinTouchPolicy.Pin"), pinPolicy) + NEWLINE
                + MessageFormat.format(res.getString("YubicoPivPinTouchPolicy.Touch"), touchPolicy);
    }

    private static String getYubicoPivFormFactorStringValue(byte[] octets) throws IOException {
        if (octets.length != 1) {
            return HexUtil.getHexClearDump(octets);
        }

        // the most significant bit marks FIPS devices
        boolean fips = (octets[0] & 0x80) != 0;

        String formFactor;
        switch (octets[0] & 0x7f) {
        case 1:
            formFactor = res.getString("YubicoPivFormFactor.UsbAKeychain");
            break;
        case 2:
            formFactor = res.getString("YubicoPivFormFactor.UsbANano");
            break;
        case 3:
            formFactor = res.getString("YubicoPivFormFactor.UsbCKeychain");
            break;
        case 4:
            formFactor = res.getString("YubicoPivFormFactor.UsbCNano");
            break;
        case 5:
            formFactor = res.getString("YubicoPivFormFactor.LightningUsbC");
            break;
        case 6:
            formFactor = res.getString("YubicoPivFormFactor.UsbABio");
            break;
        case 7:
            formFactor = res.getString("YubicoPivFormFactor.UsbCBio");
            break;
        default:
            formFactor = getYubicoPivUnknownValue(octets[0]);
            fips = false;
        }

        if (fips) {
            formFactor = MessageFormat.format(res.getString("YubicoPivFormFactor.Fips"), formFactor);
        }

        return MessageFormat.format(res.getString("YubicoPivFormFactor.Value"), formFactor);
    }

    private static String getYubicoPivUnknownValue(byte value) {
        return MessageFormat.format(res.getString("YubicoPivUnknownValue"), String.format("%02X", value & 0xff));
    }

    private static String getSMIMECapabilitiesStringValue(byte[] octets) throws IOException {

        // @formatter:off
        /*
            SMIMECapabilities ::= SEQUENCE OF SMIMECapability

            SMIMECapability ::= SEQUENCE
            {
                capabilityID OBJECT IDENTIFIER,
                parameters ANY DEFINED BY capabilityID OPTIONAL
            }
         */
        // @formatter:on

        StringBuilder sb = new StringBuilder();

        int capabilityNr = 0;

        ASN1Sequence asn1Sequence = ASN1Sequence.getInstance(octets);
        for (ASN1Encodable asn1Encodable : asn1Sequence.toArray()) {
            SMIMECapability capability = SMIMECapability.getInstance(asn1Encodable);
            ASN1ObjectIdentifier oid = capability.getCapabilityID();
            ASN1Encodable parameters = capability.getParameters();

            sb.append(MessageFormat.format(res.getString("SMIMECapability"), ++capabilityNr));
            sb.append(NEWLINE);

            sb.append(INDENT);
            sb.append(MessageFormat.format(res.getString("SMIMECapability.ObjectID"), ObjectIdUtil.toString(oid)));
            sb.append(NEWLINE);

            if (parameters != null) {
                sb.append(INDENT);
                sb.append(MessageFormat.format(res.getString("SMIMECapability.Parameter"),
                                               HexUtil.getHexString(parameters.toASN1Primitive().getEncoded())));
                sb.append(NEWLINE);
            }
        }

        return sb.toString();
    }

    private static String getBitString(byte[] octets) throws IOException {

        if (octets == null) {
            return "";
        }

        ASN1BitString derBitString = ASN1BitString.getInstance(ASN1Primitive.fromByteArray(octets));
        byte[] bitStringBytes = derBitString.getBytes();

        return new BigInteger(1, bitStringBytes).toString(2);
    }

    private static String getVeriSignNonVerified(byte[] octets) throws IOException {

        /*
            NonVerified ::= SET OF ATTRIBUTE
         */

        StringBuilder sb = new StringBuilder();

        ASN1Set asn1Set = ASN1Set.getInstance(octets);
        for (ASN1Encodable attribute : asn1Set.toArray()) {

            ASN1ObjectIdentifier attributeId = ((Attribute) attribute).getAttrType();
            ASN1Set attributeValues = ((Attribute) attribute).getAttrValues();

            for (ASN1Encodable attributeValue : attributeValues.toArray()) {

                String attributeValueStr = getAttributeValueString(attributeId, attributeValue);

                sb.append(MessageFormat.format(res.getString("genericTypeValueFormat"), attributeId.getId(), attributeValueStr));
                sb.append(NEWLINE);
            }
        }

        return sb.toString();
    }
}
