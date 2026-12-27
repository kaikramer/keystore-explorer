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
package org.kse.gui.actions;

import java.awt.Toolkit;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.text.MessageFormat;
import java.util.Base64;
import java.util.HashMap;
import java.util.Optional;

import com.formdev.flatlaf.util.SystemFileChooser;
import javax.swing.JOptionPane;
import javax.swing.KeyStroke;

import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.kse.crypto.CryptoException;
import org.kse.crypto.csr.pkcs10.Pkcs10Util;
import org.kse.crypto.csr.spkac.Spkac;
import org.kse.crypto.filetype.CryptoFileType;
import org.kse.crypto.filetype.CryptoFileUtil;
import org.kse.crypto.jwk.JwkUtil;
import org.kse.crypto.privatekey.MsPvkUtil;
import org.kse.crypto.privatekey.OpenSslPvkUtil;
import org.kse.crypto.privatekey.Pkcs8Util;
import org.kse.crypto.privatekey.PrivateKeyFormat;
import org.kse.crypto.publickey.OpenSslPubUtil;
import org.kse.crypto.signing.JarParser;
import org.kse.crypto.x509.X509CertUtil;
import org.kse.gui.CurrentDirectory;
import org.kse.gui.FileChooserFactory;
import org.kse.gui.KseFrame;
import org.kse.gui.dialogs.DPkcs12Info;
import org.kse.gui.dialogs.DViewCertificate;
import org.kse.gui.dialogs.DViewCrl;
import org.kse.gui.dialogs.DViewCsr;
import org.kse.gui.dialogs.DViewPrivateKey;
import org.kse.gui.dialogs.DViewPublicKey;
import org.kse.gui.error.DError;
import org.kse.gui.error.DProblem;
import org.kse.gui.error.Problem;
import org.kse.gui.password.DGetPassword;
import org.kse.gui.passwordmanager.Password;
import org.kse.gui.passwordmanager.PasswordManager;
import org.kse.gui.util.KseIcon;
import org.kse.utilities.io.FileNameUtil;

/**
 * Action to examine a certificate.
 */
public class ExamineFileAction extends KeyStoreExplorerAction {

    private static final long serialVersionUID = -6806220856996693050L;

    /**
     * Construct action.
     *
     * @param kseFrame KeyStore Explorer frame
     */
    public ExamineFileAction(KseFrame kseFrame) {
        super(kseFrame);

        putValue(ACCELERATOR_KEY, KeyStroke.getKeyStroke('E', Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()));
        putValue(LONG_DESCRIPTION, res.getString("ExamineFileAction.statusbar"));
        putValue(NAME, res.getString("ExamineFileAction.text"));
        putValue(SHORT_DESCRIPTION, res.getString("ExamineFileAction.tooltip"));
        putValue(SMALL_ICON, new KseIcon(
                Toolkit.getDefaultToolkit().createImage(getClass().getResource("images/examinefile.png"))));
    }

    /**
     * Do action.
     */
    @Override
    protected void doAction() {
        File file = chooseFile();
        openFile(file);
    }

    /**
     * Opens a file by detecting the file type and displaying the most appropriate dialog.
     *
     * @param file The file to open.
     */
    public void openFile(File file) {
        if (file == null) {
            return;
        }

        try {
            // detect file type and use the right action class for opening the file
            CryptoFileType fileType = CryptoFileUtil.detectFileType(file);

            switch (fileType) {
            case JAR:
                JarParser jarParser = new JarParser(file);
                X509Certificate[] signerCertificates = jarParser.getSignerCertificates();
                showCerts(signerCertificates, file.getName());
                break;
            case PKCS12_KS:
                showPkcs12Info(file);
                break;
            case JCEKS_KS:
            case JKS_KS:
            case BKS_KS:
            case BCFKS_KS:
            case UBER_KS:
            case PEM_KS:
                OpenAction openAction = new OpenAction(kseFrame);
                openAction.openKeyStore(file);
                break;
            case CERT:
                showCerts(openCertificate(file), file.getName());
                break;
            case CRL:
                openCrl(file);
                break;
            case PKCS10_CSR:
            case SPKAC_CSR:
                openCsr(file, fileType);
                break;
            case ENC_PKCS8_PVK:
            case UNENC_PKCS8_PVK:
            case ENC_OPENSSL_PVK:
            case UNENC_OPENSSL_PVK:
            case ENC_MS_PVK:
            case UNENC_MS_PVK:
            case ENC_JSON_WEB_KEY:
            case UNENC_JSON_WEB_KEY:
                openPrivateKey(file, fileType);
                break;
            case OPENSSL_PUB:
            case JSON_WEB_KEY_PUB:
                openPublicKey(file, fileType);
                break;
            case UNKNOWN:
            default:
                JOptionPane.showMessageDialog(frame, MessageFormat.format(
                                                      res.getString("ExamineFileAction.UnknownFileType.message"), file),
                                              res.getString("ExamineFileAction.ExamineFile.Title"),
                                              JOptionPane.WARNING_MESSAGE);
                break;
            }
        } catch (FileNotFoundException | NoSuchFileException ex) {
            JOptionPane.showMessageDialog(frame,
                                          MessageFormat.format(res.getString("ExamineFileAction.NotFile.message"),
                                                               file),
                                          res.getString("ExamineFileAction.ExamineFile.Title"),
                                          JOptionPane.WARNING_MESSAGE);
        } catch (Exception ex) {
            DError.displayError(frame, ex);
        }
    }

    private void showPkcs12Info(File file) throws IOException, CryptoException {
        Password password;
        PasswordManager passwordManager = PasswordManager.getInstance();
        boolean passwordManagerWanted = false;

        if (passwordManager.isKeyStorePasswordKnown(file)) {
            unlockPasswordManager();
            password = passwordManager.getKeyStorePassword(file).map(Password::new).orElse(null);
        } else {
            DGetPassword dGetPassword = new DGetPassword(frame, MessageFormat.format(
                    res.getString("OpenAction.UnlockKeyStore.Title"), file.getName()), true);
            dGetPassword.setLocationRelativeTo(frame);
            dGetPassword.setVisible(true);

            password = dGetPassword.getPassword();
            passwordManagerWanted = dGetPassword.isPasswordManagerWanted();
            if (passwordManagerWanted) {
                unlockPasswordManager();
            }
        }

        if (password == null || password.isNulled()) {
            return;
        }

        byte[] p12Data = Files.readAllBytes(file.toPath());

        DPkcs12Info dPkcs12Info = new DPkcs12Info(frame, p12Data, password, file);
        dPkcs12Info.setLocationRelativeTo(frame);
        dPkcs12Info.setVisible(true);

        if (passwordManagerWanted) {
            passwordManager.update(file, password.toCharArray(), new HashMap<>());
        }

        if (!dPkcs12Info.isCancelled()) {
            new OpenAction(kseFrame).openKeyStore(file, new String(password.toCharArray()));
        }
    }

    private void showCerts(X509Certificate[] certs, String fileName) throws CryptoException {
        if ((certs != null) && (certs.length > 0)) {
            DViewCertificate dViewCertificate = new DViewCertificate(frame, MessageFormat.format(
                    res.getString("ExamineFileAction.CertDetailsFile.Title"), fileName), certs, kseFrame,
                                                                     DViewCertificate.IMPORT_EXPORT);
            dViewCertificate.setLocationRelativeTo(frame);
            dViewCertificate.setVisible(true);
        }
    }

    private void openCrl(File file) {
        if (file == null) {
            return;
        }

        X509CRL crl = null;
        try {
            byte[] data = Files.readAllBytes(file.toPath());
            crl = X509CertUtil.loadCRL(data);
        } catch (Exception ex) {
            String problemStr = MessageFormat.format(res.getString("ExamineFileAction.NoOpenCrl.Problem"),
                                                     file.getName());

            String[] causes = new String[] { res.getString("ExamineFileAction.NotCrl.Cause"),
                                             res.getString("ExamineFileAction.CorruptedCrl.Cause") };

            Problem problem = new Problem(problemStr, causes, ex);

            DProblem dProblem = new DProblem(frame, res.getString("ExamineFileAction.ProblemOpeningCrl.Title"),
                                             problem);
            dProblem.setLocationRelativeTo(frame);
            dProblem.setVisible(true);
        }

        if (crl != null) {
            DViewCrl dViewCrl = new DViewCrl(frame, MessageFormat.format(
                    res.getString("ExamineFileAction.CrlDetailsFile.Title"), file.getName()), crl);
            dViewCrl.setLocationRelativeTo(frame);
            dViewCrl.setVisible(true);
        }
    }

    private void openCsr(File file, CryptoFileType fileType) throws CryptoException {
        if (file == null) {
            return;
        }

        PKCS10CertificationRequest pkcs10Csr = null;
        Spkac spkacCsr = null;

        try {
            byte[] data = decodeIfBase64(Files.readAllBytes(file.toPath()));
            if (fileType == CryptoFileType.PKCS10_CSR) {
                pkcs10Csr = Pkcs10Util.loadCsr(data);
            } else if (fileType == CryptoFileType.SPKAC_CSR) {
                spkacCsr = new Spkac(data);
            }
        } catch (Exception ex) {
            String problemStr = MessageFormat.format(res.getString("ExamineFileAction.NoOpenCsr.Problem"),
                                                     file.getName());

            String[] causes = new String[] { res.getString("ExamineFileAction.NotCsr.Cause"),
                                             res.getString("ExamineFileAction.CorruptedCsr.Cause") };

            Problem problem = new Problem(problemStr, causes, ex);

            DProblem dProblem = new DProblem(frame, res.getString("ExamineFileAction.ProblemOpeningCsr.Title"),
                                             problem);
            dProblem.setLocationRelativeTo(frame);
            dProblem.setVisible(true);

            return;
        }

        if (pkcs10Csr != null) {
            DViewCsr dViewCsr = new DViewCsr(frame, MessageFormat.format(
                    res.getString("ExamineFileAction.CsrDetailsFile.Title"), file.getName()), pkcs10Csr);
            dViewCsr.setLocationRelativeTo(frame);
            dViewCsr.setVisible(true);
        } else {
            DViewCsr dViewCsr = new DViewCsr(frame, MessageFormat.format(
                    res.getString("ExamineFileAction.CsrDetailsFile.Title"), file.getName()), spkacCsr);
            dViewCsr.setLocationRelativeTo(frame);
            dViewCsr.setVisible(true);
        }
    }

    private void openPrivateKey(File file, CryptoFileType fileType) throws IOException, CryptoException {

        byte[] data = decodeIfBase64(Files.readAllBytes(file.toPath()));
        PrivateKey privKey = null;
        PrivateKeyFormat format = null;
        Password password;

        switch (fileType) {
        case ENC_PKCS8_PVK:
            password = getPassword(file);
            if (password == null || password.isNulled()) {
                return;
            }
            privKey = Pkcs8Util.loadEncrypted(data, password);
            format = PrivateKeyFormat.PKCS8;
            break;
        case UNENC_PKCS8_PVK:
            privKey = Pkcs8Util.load(data);
            format = PrivateKeyFormat.PKCS8;
            break;
        case ENC_OPENSSL_PVK:
            password = getPassword(file);
            if (password == null || password.isNulled()) {
                return;
            }
            privKey = OpenSslPvkUtil.loadEncrypted(data, password);
            format = PrivateKeyFormat.PKCS1;
            break;
        case UNENC_OPENSSL_PVK:
            privKey = OpenSslPvkUtil.load(data);
            format = PrivateKeyFormat.PKCS1;
            break;
        case ENC_MS_PVK:
            password = getPassword(file);
            if (password == null || password.isNulled()) {
                return;
            }
            privKey = MsPvkUtil.loadEncrypted(data, password);
            format = PrivateKeyFormat.MSPVK;
            break;
        case UNENC_MS_PVK:
            privKey = MsPvkUtil.load(data);
            format = PrivateKeyFormat.MSPVK;
            break;
        case ENC_JSON_WEB_KEY:
            password = getPassword(file);
            if (password == null || password.isNulled()) {
                return;
            }
            privKey = JwkUtil.toPrivateKey(JwkUtil.load(data, password));
            format = PrivateKeyFormat.JWK;
            break;
        case UNENC_JSON_WEB_KEY:
            privKey = JwkUtil.toPrivateKey(JwkUtil.load(data));
            format = PrivateKeyFormat.JWK;
            break;
        default:
            break;
        }

        DViewPrivateKey dViewPrivateKey = new DViewPrivateKey(frame, MessageFormat.format(
                res.getString("ExamineFileAction.PrivateKeyDetailsFile.Title"), file.getName()), FileNameUtil.removeExtension(file.getName()), privKey,
                                                              preferences, Optional.ofNullable(format));
        dViewPrivateKey.setLocationRelativeTo(frame);
        dViewPrivateKey.setVisible(true);
    }

    private void openPublicKey(File file, CryptoFileType fileType) throws IOException, CryptoException {
        byte[] data = decodeIfBase64(Files.readAllBytes(file.toPath()));
        PublicKey publicKey = null;

        switch (fileType) {
        case OPENSSL_PUB:
            publicKey = OpenSslPubUtil.load(data);
            break;
        case JSON_WEB_KEY_PUB:
            publicKey = JwkUtil.toPublicKey(JwkUtil.load(data));
            break;
        default:
            break;
        }

        DViewPublicKey dViewPublicKey = new DViewPublicKey(frame,
                MessageFormat.format(res.getString("ExamineFileAction.PublicKeyDetailsFile.Title"), file.getName()),
                FileNameUtil.removeExtension(file.getName()), publicKey);
        dViewPublicKey.setLocationRelativeTo(frame);
        dViewPublicKey.setVisible(true);
    }

    private static byte[] decodeIfBase64(byte[] data) {
        try {
            return Base64.getDecoder().decode(new String(data, StandardCharsets.US_ASCII).trim());
        } catch(IllegalArgumentException e) {
            // was not valid b64
        }
        return data;
    }

    private Password getPassword(File file) {
        DGetPassword dGetPassword = new DGetPassword(frame, MessageFormat.format(
                res.getString("ExamineFileAction.EnterPassword.Title"), file.getName()));
        dGetPassword.setLocationRelativeTo(frame);
        dGetPassword.setVisible(true);
        return dGetPassword.getPassword();
    }

    private File chooseFile() {
        SystemFileChooser chooser = FileChooserFactory.getAllFileChooser();
        chooser.setCurrentDirectory(CurrentDirectory.get());
        chooser.setDialogTitle(res.getString("ExamineFileAction.ExamineFile.Title"));
        chooser.setMultiSelectionEnabled(false);
        chooser.setApproveButtonText(res.getString("ExamineFileAction.ExamineFile.button"));

        int rtnValue = chooser.showOpenDialog(frame);
        if (rtnValue == SystemFileChooser.APPROVE_OPTION) {
            File openFile = chooser.getSelectedFile();
            CurrentDirectory.updateForFile(openFile);
            return openFile;
        }
        return null;
    }
}
