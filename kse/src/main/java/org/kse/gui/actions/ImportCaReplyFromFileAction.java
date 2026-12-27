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
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.security.Key;
import java.security.cert.X509Certificate;
import java.text.MessageFormat;
import java.util.ArrayList;

import com.formdev.flatlaf.util.SystemFileChooser;
import javax.swing.JOptionPane;

import org.kse.crypto.keystore.KeyStoreType;
import org.kse.crypto.keystore.KseKeyStore;
import org.kse.crypto.x509.X509CertUtil;
import org.kse.gui.CurrentDirectory;
import org.kse.gui.FileChooserFactory;
import org.kse.gui.KseFrame;
import org.kse.gui.dialogs.DViewCertificate;
import org.kse.gui.error.DError;
import org.kse.gui.error.DProblem;
import org.kse.gui.error.Problem;
import org.kse.gui.passwordmanager.Password;
import org.kse.gui.util.KseIcon;
import org.kse.utilities.history.HistoryAction;
import org.kse.utilities.history.KeyStoreHistory;
import org.kse.utilities.history.KeyStoreState;

/**
 * Action to import a CA Reply into the selected key pair entry.
 */
public class ImportCaReplyFromFileAction extends AuthorityCertificatesAction implements HistoryAction {
    private static final long serialVersionUID = 8516357420696038325L;

    /**
     * Construct action.
     *
     * @param kseFrame KeyStore Explorer frame
     */
    public ImportCaReplyFromFileAction(KseFrame kseFrame) {
        super(kseFrame);

        putValue(LONG_DESCRIPTION, res.getString("ImportCaReplyFromFileAction.statusbar"));
        putValue(NAME, res.getString("ImportCaReplyFromFileAction.text"));
        putValue(SHORT_DESCRIPTION, res.getString("ImportCaReplyFromFileAction.tooltip"));
        putValue(SMALL_ICON, new KseIcon(
                Toolkit.getDefaultToolkit().createImage(getClass().getResource("images/importcareplyfile.png"))));
    }

    @Override
    public String getHistoryDescription() {
        return (String) getValue(NAME);
    }

    /**
     * Do action.
     */
    @Override
    protected void doAction() {
        try {
            KeyStoreHistory history = kseFrame.getActiveKeyStoreHistory();
            KeyStoreState currentState = history.getCurrentState();

            String alias = kseFrame.getSelectedEntryAlias();

            Password password = getEntryPassword(alias, currentState);

            if (password == null) {
                return;
            }

            KeyStoreState newState = currentState.createBasisForNextState(this);

            KseKeyStore keyStore = newState.getKeyStore();
            KeyStoreType keyStoreType = KeyStoreType.resolveJce(keyStore.getType());

            Key privateKey = keyStore.getKey(alias, password.toCharArray());

            File caReplyFile = chooseCaFile();
            if (caReplyFile == null) {
                return;
            }

            X509Certificate[] certs = openCaReply(caReplyFile);

            if ((certs == null) || (certs.length == 0)) {
                return;
            }

            certs = X509CertUtil.orderX509CertChain(certs);

            X509Certificate[] exitingEntryCerts = X509CertUtil.orderX509CertChain(
                    X509CertUtil.convertCertificates(keyStore.getCertificateChain(alias)));

            if (!certs[0].getPublicKey().equals(exitingEntryCerts[0].getPublicKey())) {
                JOptionPane.showMessageDialog(frame,
                                              res.getString("ImportCaReplyFromFileAction.NoMatchPubKeyCaReply.message"),
                                              res.getString("ImportCaReplyFromFileAction.ImportCaReply.Title"),
                                              JOptionPane.WARNING_MESSAGE);
                return;
            }

            // Holds the new certificate chain for the entry should the import succeed
            X509Certificate[] newCertChain = null;

            if (!preferences.getCaCertsSettings().isImportCaReplyTrustCheckEnabled()) {
                newCertChain = certs;
            } else {
                KseKeyStore caCertificates = getCaCertificates();
                KseKeyStore windowsTrustedRootCertificates = getWindowsTrustedRootCertificates();

                // PKCS #7 reply - try and match the self-signed root with any
                // of the certificates in the CA Certificates or current KeyStore
                if (certs.length > 1) {
                    X509Certificate rootCert = certs[certs.length - 1];
                    String matchAlias = null;

                    if (caCertificates != null) { // Match against CA Certificates KeyStore
                        matchAlias = X509CertUtil.matchCertificate(caCertificates, rootCert);
                    }

                    // Match against Windows Trusted Root Certificates KeyStore
                    if ((windowsTrustedRootCertificates != null) && (matchAlias == null)) {
                        matchAlias = X509CertUtil.matchCertificate(windowsTrustedRootCertificates, rootCert);
                    }

                    if (matchAlias == null) { // Match against current KeyStore
                        matchAlias = X509CertUtil.matchCertificate(keyStore, rootCert);
                    }

                    if (matchAlias == null) {
                        // No match for the root certificate - display the certificate to the user for confirmation
                        JOptionPane.showMessageDialog(frame, res.getString(
                                                              "ImportCaReplyFromFileAction" +
                                                              ".NoMatchRootCertCaReplyConfirm.message"),
                                                      res.getString("ImportCaReplyFromFileAction.ImportCaReply.Title"),
                                                      JOptionPane.INFORMATION_MESSAGE);

                        DViewCertificate dViewCertificate = new DViewCertificate(frame, MessageFormat.format(
                                res.getString("ImportCaReplyFromFileAction.CertDetailsFile.Title"),
                                caReplyFile.getName()), new X509Certificate[] { rootCert }, null,
                                                                                 DViewCertificate.NONE);
                        dViewCertificate.setLocationRelativeTo(frame);
                        dViewCertificate.setVisible(true);

                        int selected = JOptionPane.showConfirmDialog(frame, res.getString(
                                "ImportCaReplyFromFileAction.AcceptCaReply.message"), res.getString(
                                "ImportCaReplyFromFileAction.ImportCaReply.Title"), JOptionPane.YES_NO_OPTION);
                        if (selected != JOptionPane.YES_OPTION) {
                            return;
                        }

                        newCertChain = certs;
                    } else {
                        newCertChain = certs;
                    }
                }
                // Single X.509 certificate reply - try and establish a chain of
                // trust from the certificate and ending with a root CA self-signed certificate
                else {
                    // Establish trust against current KeyStore
                    ArrayList<KseKeyStore> compKeyStores = new ArrayList<>();
                    compKeyStores.add(keyStore);

                    if (caCertificates != null) {
                        // Establish trust against CA Certificates KeyStore
                        compKeyStores.add(caCertificates);
                    }

                    if (windowsTrustedRootCertificates != null) {
                        // Establish trust against Windows Trusted Root Certificates KeyStore
                        compKeyStores.add(windowsTrustedRootCertificates);
                    }

                    X509Certificate[] trustChain = X509CertUtil.establishTrust(certs[0], compKeyStores.toArray(
                            KseKeyStore[]::new));

                    if (trustChain != null) {
                        newCertChain = trustChain;
                    } else {
                        // Cannot establish trust for the certificate - fail
                        JOptionPane.showMessageDialog(frame, res.getString(
                                                              "ImportCaReplyFromFileAction.NoTrustCaReply.message"),
                                                      res.getString("ImportCaReplyFromFileAction.ImportCaReply.Title"),
                                                      JOptionPane.WARNING_MESSAGE);
                        return;
                    }
                }
            }

            if (keyStoreType.isFileBased()) {
                // TODO: why or when is delete actually necessary???
                keyStore.deleteEntry(alias);
                keyStore.setKeyEntry(alias, privateKey, password.toCharArray(), newCertChain);
            } else {
                keyStore.setKeyEntry(alias, privateKey, password.toCharArray(), newCertChain);
            }

            currentState.append(newState);

            kseFrame.updateControls(true);

            JOptionPane.showMessageDialog(frame,
                                          res.getString("ImportCaReplyFromFileAction.ImportCaReplySuccessful.message"),
                                          res.getString("ImportCaReplyFromFileAction.ImportCaReply.Title"),
                                          JOptionPane.INFORMATION_MESSAGE);
        } catch (Exception ex) {
            DError.displayError(frame, ex);
        }
    }

    private File chooseCaFile() {
        SystemFileChooser chooser = FileChooserFactory.getCaReplyFileChooser();
        chooser.setCurrentDirectory(CurrentDirectory.get());
        chooser.setDialogTitle(res.getString("ImportCaReplyFromFileAction.ImportCaReply.Title"));
        chooser.setMultiSelectionEnabled(false);
        chooser.setApproveButtonText(res.getString("ImportCaReplyFromFileAction.ImportCaReply.button"));

        int rtnValue = chooser.showOpenDialog(frame);
        if (rtnValue == SystemFileChooser.APPROVE_OPTION) {
            File openFile = chooser.getSelectedFile();
            CurrentDirectory.updateForFile(openFile);
            return openFile;
        }

        return null;
    }

    private X509Certificate[] openCaReply(File caReply) {
        try {
            byte[] caReplyData = Files.readAllBytes(caReply.toPath());
            X509Certificate[] certs = X509CertUtil.loadCertificates(caReplyData);

            if (certs.length == 0) {
                JOptionPane.showMessageDialog(frame, MessageFormat.format(
                                                      res.getString("ImportCaReplyFromFileAction.NoCertsFound.message"), caReply),
                                              res.getString("ImportCaReplyFromFileAction.OpenCaReply.Title"),
                                              JOptionPane.WARNING_MESSAGE);
            }

            return certs;
        } catch (FileNotFoundException | NoSuchFileException ex) {
            JOptionPane.showMessageDialog(frame, MessageFormat.format(
                                                  res.getString("ImportCaReplyFromFileAction.NoReadFile.message"), caReply),
                                          res.getString("ImportCaReplyFromFileAction.OpenCaReply.Title"),
                                          JOptionPane.WARNING_MESSAGE);
            return null;
        } catch (Exception ex) {
            String problemStr = MessageFormat.format(res.getString("ImportCaReplyFromFileAction.NoOpenCaReply.Problem"),
                                                     caReply.getName());

            String[] causes = new String[] { res.getString("ImportCaReplyFromFileAction.NotCaReply.Cause"),
                                             res.getString("ImportCaReplyFromFileAction.CorruptedCaReply.Cause") };

            Problem problem = new Problem(problemStr, causes, ex);

            DProblem dProblem = new DProblem(frame,
                                             res.getString("ImportCaReplyFromFileAction.ProblemOpeningCaReply.Title"),

                                             problem);
            dProblem.setLocationRelativeTo(frame);
            dProblem.setVisible(true);

            return null;
        }
    }
}
