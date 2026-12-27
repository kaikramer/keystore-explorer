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
package org.kse.gui.dialogs;

import static org.kse.gui.MiGUtil.addButtonSeparator;

import java.awt.Color;
import java.awt.Container;
import java.awt.Dialog;
import java.awt.Dimension;
import java.awt.Toolkit;
import java.awt.Window;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.IOException;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.text.MessageFormat;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.Enumeration;
import java.util.List;
import java.util.ResourceBundle;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JSeparator;
import javax.swing.JTextField;
import javax.swing.JTree;
import javax.swing.ScrollPaneConstants;
import javax.swing.SwingUtilities;
import javax.swing.ToolTipManager;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.TreeNode;
import javax.swing.tree.TreePath;
import javax.swing.tree.TreeSelectionModel;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.util.encoders.Hex;
import org.kse.KSE;
import org.kse.crypto.CryptoException;
import org.kse.crypto.KeyInfo;
import org.kse.crypto.keypair.KeyPairUtil;
import org.kse.crypto.signing.SignatureType;
import org.kse.crypto.x509.X500NameUtils;
import org.kse.crypto.x509.X509CertUtil;
import org.kse.crypto.x509.X509CertificateGenerator;
import org.kse.crypto.x509.X509CertificateVersion;
import org.kse.gui.CursorUtil;
import org.kse.gui.KseFrame;
import org.kse.gui.MiGUtil;
import org.kse.gui.PlatformUtil;
import org.kse.gui.actions.ExportKeyPairCertificateChainAction;
import org.kse.gui.actions.ImportTrustedCertificateAction;
import org.kse.gui.actions.VerifyCertificateAction;
import org.kse.gui.components.JResizableDialog;
import org.kse.gui.crypto.JCertificateFingerprint;
import org.kse.gui.crypto.JDistinguishedName;
import org.kse.gui.dialogs.extensions.DViewExtensions;
import org.kse.gui.error.DError;
import org.kse.gui.preferences.PreferencesManager;
import org.kse.gui.preferences.data.KsePreferences;
import org.kse.gui.util.KseIcon;
import org.kse.utilities.DialogViewer;
import org.kse.utilities.StringUtils;
import org.kse.utilities.asn1.Asn1Exception;

import net.miginfocom.swing.MigLayout;

/**
 * Displays the details of one or more X.509 certificates. The details of one
 * certificate are displayed at a time with selector buttons allowing the
 * movement to another of the certificates.
 */
public class DViewCertificate extends JResizableDialog {
    private static final long serialVersionUID = 1L;

    private static ResourceBundle res = ResourceBundle.getBundle("org/kse/gui/dialogs/resources");

    private KsePreferences preferences = PreferencesManager.getPreferences();

    public static final int TEXT_FIELD_WIDTH = 50;

    public static final int NONE = 0;
    public static final int IMPORT = 1;
    public static final int EXPORT = 2;
    public static final int IMPORT_EXPORT = 3;
    private int importExport = 0;

    private KseFrame kseFrame;

    private JLabel jlHierarchy;
    private JTree jtrHierarchy;
    private JScrollPane jspHierarchy;
    private JLabel jlVersion;
    private JTextField jtfVersion;
    private JLabel jlSubject;
    private JDistinguishedName jdnSubject;
    private JLabel jlIssuer;
    private JDistinguishedName jdnIssuer;
    private JLabel jlSerialNumberHex;
    private JTextField jtfSerialNumberHex;
    private JLabel jlSerialNumberDec;
    private JTextField jtfSerialNumberDec;
    private JLabel jlValidFrom;
    private JTextField jtfValidFrom;
    private JLabel jlValidUntil;
    private JTextField jtfValidUntil;
    private JLabel jlValidityProgress;
    private JProgressBar jpbValidityProgress;
    private JLabel jlValidityDays;
    private JTextField jtfValidityDays;
    private JLabel jlPublicKey;
    private JTextField jtfPublicKey;
    private JButton jbViewPublicKeyDetails;
    private JLabel jlSignatureAlgorithm;
    private JTextField jtfSignatureAlgorithm;
    private JLabel jlFingerprint;
    private JCertificateFingerprint jcfFingerprint;
    private JButton jbExtensions;
    private JButton jbPem;
    private JButton jbAsn1;
    private JButton jbImport;
    private JButton jbExport;
    private JButton jbOK;
    private JButton jbVerify;

    private X509Certificate[] certs;

    /**
     * Creates a new DViewCertificate dialog.
     *
     * @param parent       Parent frame
     * @param title        The dialog title
     * @param certs        Certificate(s) to display
     * @param kseFrame     Reference to main class with currently opened keystores and their contents
     * @param importExport Show import button/export button/no extra button?
     * @throws CryptoException A problem was encountered getting the certificates' details
     */
    public DViewCertificate(Window parent, String title, X509Certificate[] certs, KseFrame kseFrame, int importExport)
            throws CryptoException {
        super(parent, title, Dialog.ModalityType.MODELESS);
        this.kseFrame = kseFrame;
        this.importExport = importExport;
        this.certs = certs;
        initComponents(certs);
    }

    private void initComponents(X509Certificate[] certs) throws CryptoException {
        jlHierarchy = new JLabel(res.getString("DViewCertificate.jlHierarchy.text"));

        jtrHierarchy = new JTree(createCertificateNodes(certs));
        jtrHierarchy.setRowHeight(Math.max(18, jtrHierarchy.getRowHeight()));
        jtrHierarchy.getSelectionModel().setSelectionMode(TreeSelectionModel.SINGLE_TREE_SELECTION);
        ToolTipManager.sharedInstance().registerComponent(jtrHierarchy);
        jtrHierarchy.setCellRenderer(new CertificateTreeCellRend());
        jtrHierarchy.setRootVisible(false);

        TreeNode topNode = (TreeNode) jtrHierarchy.getModel().getRoot();
        expandTree(jtrHierarchy, new TreePath(topNode));

        jspHierarchy = PlatformUtil.createScrollPane(jtrHierarchy, ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
                                                     ScrollPaneConstants.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        int height = jtrHierarchy.getRowHeight() * jtrHierarchy.getRowCount();
        height = Math.max(height, 75);
        height = Math.min(height, jtrHierarchy.getRowHeight() * 10);
        jspHierarchy.setPreferredSize(new Dimension(100, height));

        jlVersion = new JLabel(res.getString("DViewCertificate.jlVersion.text"));

        jtfVersion = new JTextField(TEXT_FIELD_WIDTH);
        jtfVersion.setEditable(false);
        jtfVersion.setToolTipText(res.getString("DViewCertificate.jtfVersion.tooltip"));

        jlSubject = new JLabel(res.getString("DViewCertificate.jlSubject.text"));

        jdnSubject = new JDistinguishedName(res.getString("DViewCertificate.Subject.Title"), TEXT_FIELD_WIDTH, false);
        jdnSubject.setToolTipText(res.getString("DViewCertificate.jdnSubject.tooltip"));

        jlIssuer = new JLabel(res.getString("DViewCertificate.jlIssuer.text"));

        jdnIssuer = new JDistinguishedName(res.getString("DViewCertificate.Issuer.Title"), TEXT_FIELD_WIDTH, false);
        jdnIssuer.setToolTipText(res.getString("DViewCertificate.jdnIssuer.tooltip"));

        jlSerialNumberHex = new JLabel(res.getString("DViewCertificate.jlSerialNumberHex.text"));

        jtfSerialNumberHex = new JTextField(TEXT_FIELD_WIDTH);
        jtfSerialNumberHex.setEditable(false);
        jtfSerialNumberHex.setToolTipText(res.getString("DViewCertificate.jtfSerialNumberHex.tooltip"));
        jtfSerialNumberHex.setCaretPosition(0);

        jlSerialNumberDec = new JLabel(res.getString("DViewCertificate.jlSerialNumberDec.text"));

        jtfSerialNumberDec = new JTextField(TEXT_FIELD_WIDTH);
        jtfSerialNumberDec.setEditable(false);
        jtfSerialNumberDec.setToolTipText(res.getString("DViewCertificate.jtfSerialNumberDec.tooltip"));
        jtfSerialNumberDec.setCaretPosition(0);

        jlValidFrom = new JLabel(res.getString("DViewCertificate.jlValidFrom.text"));

        jtfValidFrom = new JTextField(TEXT_FIELD_WIDTH);
        jtfValidFrom.setEditable(false);
        jtfValidFrom.setToolTipText(res.getString("DViewCertificate.jtfValidFrom.tooltip"));

        jlValidUntil = new JLabel(res.getString("DViewCertificate.jlValidUntil.text"));

        jtfValidUntil = new JTextField(TEXT_FIELD_WIDTH);
        jtfValidUntil.setEditable(false);
        jtfValidUntil.setToolTipText(res.getString("DViewCertificate.jtfValidUntil.tooltip"));

        jlValidityProgress = new JLabel(res.getString("DViewCertificate.jlValidityProgress.text"));
        jpbValidityProgress = new JProgressBar(0, 100);
        jpbValidityProgress.setToolTipText(res.getString("DViewCertificate.jpbValidityProgress.tooltip"));
        jpbValidityProgress.setStringPainted(true);

        jlValidityDays = new JLabel(res.getString("DViewCertificate.jlValidityDays.text"));
        jtfValidityDays = new JTextField(TEXT_FIELD_WIDTH);
        jtfValidityDays.setToolTipText(res.getString("DViewCertificate.jtfValidityDays.tooltip"));
        jtfValidityDays.setEditable(false);

        jlPublicKey = new JLabel(res.getString("DViewCertificate.jlPublicKey.text"));

        jtfPublicKey = new JTextField(TEXT_FIELD_WIDTH);
        jtfPublicKey.setEditable(false);
        jtfPublicKey.setToolTipText(res.getString("DViewCertificate.jtfPublicKey.tooltip"));

        jbViewPublicKeyDetails = new JButton();
        jbViewPublicKeyDetails.setToolTipText(res.getString("DViewCertificate.jbViewPublicKeyDetails.tooltip"));
        jbViewPublicKeyDetails.setIcon(new KseIcon(
                Toolkit.getDefaultToolkit().createImage(getClass().getResource("images/viewpubkey.png"))));

        jlSignatureAlgorithm = new JLabel(res.getString("DViewCertificate.jlSignatureAlgorithm.text"));

        jtfSignatureAlgorithm = new JTextField(TEXT_FIELD_WIDTH);
        jtfSignatureAlgorithm.setEditable(false);
        jtfSignatureAlgorithm.setToolTipText(res.getString("DViewCertificate.jtfSignatureAlgorithm.tooltip"));

        jlFingerprint = new JLabel(res.getString("DViewCertificate.jlFingerprint.text"));

        jcfFingerprint = new JCertificateFingerprint(40);

        jbExtensions = new JButton(res.getString("DViewCertificate.jbExtensions.text"));
        jbExtensions.setToolTipText(res.getString("DViewCertificate.jbExtensions.tooltip"));
        PlatformUtil.setMnemonic(jbExtensions, res.getString("DViewCertificate.jbExtensions.mnemonic").charAt(0));

        jbPem = new JButton(res.getString("DViewCertificate.jbPem.text"));
        jbPem.setToolTipText(res.getString("DViewCertificate.jbPem.tooltip"));
        PlatformUtil.setMnemonic(jbPem, res.getString("DViewCertificate.jbPem.mnemonic").charAt(0));

        jbAsn1 = new JButton(res.getString("DViewCertificate.jbAsn1.text"));
        jbAsn1.setToolTipText(res.getString("DViewCertificate.jbAsn1.tooltip"));
        PlatformUtil.setMnemonic(jbAsn1, res.getString("DViewCertificate.jbAsn1.mnemonic").charAt(0));

        jbImport = new JButton(res.getString("DViewCertificate.jbImportExport.import.text"));
        jbImport.setToolTipText(res.getString("DViewCertificate.jbImportExport.import.tooltip"));
        jbImport.setVisible(importExport == IMPORT || importExport == IMPORT_EXPORT);
        PlatformUtil.setMnemonic(jbImport, res.getString("DViewCertificate.jbImport.mnemonic").charAt(0));

        jbExport = new JButton(res.getString("DViewCertificate.jbImportExport.export.text"));
        jbExport.setToolTipText(res.getString("DViewCertificate.jbImportExport.export.tooltip"));
        jbExport.setVisible(importExport == EXPORT || importExport == IMPORT_EXPORT);
        PlatformUtil.setMnemonic(jbExport, res.getString("DViewCertificate.jbExport.mnemonic").charAt(0));

        jbOK = new JButton(res.getString("DViewCertificate.jbOK.text"));

        jbVerify = new JButton(res.getString("DViewCertificate.jbVerify.text"));
        jbVerify.setToolTipText(res.getString("DViewCertificate.jbVerify.tooltip"));
        jbVerify.setVisible(importExport != NONE);
        PlatformUtil.setMnemonic(jbVerify, res.getString("DViewCertificate.jbVerify.mnemonic").charAt(0));

        Container pane = getContentPane();
        pane.setLayout(new MigLayout("insets dialog, fill", "[right]unrel[]", "[]unrel[]"));
        pane.add(jlHierarchy, "top");
        pane.add(jspHierarchy, "grow, push, split");
        pane.add(MiGUtil.createIconButtonSpacer(), "wrap");
        pane.add(jlVersion, "");
        pane.add(jtfVersion, "growx, pushx, split");
        pane.add(MiGUtil.createIconButtonSpacer(), "wrap");
        pane.add(jlSubject, "");
        pane.add(jdnSubject, "growx, wrap");
        pane.add(jlIssuer, "");
        pane.add(jdnIssuer, "growx, wrap");
        pane.add(jlSerialNumberHex, "");
        pane.add(jtfSerialNumberHex, "growx, pushx, split");
        pane.add(MiGUtil.createIconButtonSpacer(), "wrap");
        pane.add(jlSerialNumberDec, "");
        pane.add(jtfSerialNumberDec, "growx, pushx, split");
        pane.add(MiGUtil.createIconButtonSpacer(), "wrap");
        pane.add(jlValidFrom, "");
        pane.add(jtfValidFrom, "growx, pushx, split");
        pane.add(MiGUtil.createIconButtonSpacer(), "wrap");
        pane.add(jlValidUntil, "");
        pane.add(jtfValidUntil, "growx, pushx, split");
        pane.add(MiGUtil.createIconButtonSpacer(), "wrap");
        pane.add(jlValidityProgress, "");
        pane.add(jpbValidityProgress, "growx, pushx, split");
        pane.add(MiGUtil.createIconButtonSpacer(), "wrap");
        pane.add(jlValidityDays);
        pane.add(jtfValidityDays, "growx, pushx, split");
        pane.add(MiGUtil.createIconButtonSpacer(), "wrap");
        pane.add(jlPublicKey, "");
        pane.add(jtfPublicKey, "growx, pushx, split");
        pane.add(jbViewPublicKeyDetails, "wrap");
        pane.add(jlSignatureAlgorithm, "");
        pane.add(jtfSignatureAlgorithm, "growx, pushx, split");
        pane.add(MiGUtil.createIconButtonSpacer(), "wrap");
        pane.add(jlFingerprint, "");
        pane.add(jcfFingerprint, "spanx, growx, wrap para");
        pane.add(jbImport, "hidemode 1, spanx, split");
        pane.add(jbExport, "hidemode 1");
        addButtonSeparator(pane, jbImport.isVisible() || jbExport.isVisible());
        pane.add(jbVerify, "hidemode 1");
        addButtonSeparator(pane, jbVerify.isVisible());
        pane.add(jbExtensions, "");
        pane.add(jbPem, "");
        pane.add(jbAsn1, "wrap");
        pane.add(new JSeparator(), "spanx, growx, wrap 15"); // don't push so that the tree view can grow
        pane.add(jbOK, "spanx, tag ok");

        jtrHierarchy.addTreeSelectionListener(evt -> {
            try {
                CursorUtil.setCursorBusy(DViewCertificate.this);
                populateDetails();
            } finally {
                CursorUtil.setCursorFree(DViewCertificate.this);
            }
        });

        jbOK.addActionListener(evt -> okPressed());

        jbExport.addActionListener(evt -> {
            try {
                CursorUtil.setCursorBusy(DViewCertificate.this);
                exportPressed();
            } finally {
                CursorUtil.setCursorFree(DViewCertificate.this);
            }
        });

        jbExtensions.addActionListener(evt -> {
            try {
                CursorUtil.setCursorBusy(DViewCertificate.this);
                extensionsPressed();
            } finally {
                CursorUtil.setCursorFree(DViewCertificate.this);
            }
        });

        jbImport.addActionListener(evt -> {
            try {
                CursorUtil.setCursorBusy(DViewCertificate.this);
                importPressed();
            } finally {
                CursorUtil.setCursorFree(DViewCertificate.this);
            }
        });

        jbViewPublicKeyDetails.addActionListener(evt -> {
            try {
                CursorUtil.setCursorBusy(DViewCertificate.this);
                pubKeyDetailsPressed();
            } finally {
                CursorUtil.setCursorFree(DViewCertificate.this);
            }
        });

        jbPem.addActionListener(evt -> {
            try {
                CursorUtil.setCursorBusy(DViewCertificate.this);
                pemEncodingPressed();
            } finally {
                CursorUtil.setCursorFree(DViewCertificate.this);
            }
        });

        jbAsn1.addActionListener(evt -> {
            try {
                CursorUtil.setCursorBusy(DViewCertificate.this);
                asn1DumpPressed();
            } finally {
                CursorUtil.setCursorFree(DViewCertificate.this);
            }
        });

        jbVerify.addActionListener(evt -> {
            try {
                CursorUtil.setCursorBusy(DViewCertificate.this);
                verifyPressed();
            } finally {
                CursorUtil.setCursorFree(DViewCertificate.this);
            }
        });

        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent evt) {
                closeDialog();
            }
        });

        setResizable(true);

        // select (first) leaf in certificate tree
        DefaultMutableTreeNode firstLeaf = ((DefaultMutableTreeNode) topNode).getFirstLeaf();
        jtrHierarchy.setSelectionPath(new TreePath(firstLeaf.getPath()));

        getRootPane().setDefaultButton(jbOK);

        pack();

        // set the minimum size to preferred size so that the dialog always looks good
        setMinimumSize(getPreferredSize());
        restoreSize();

        SwingUtilities.invokeLater(() -> jbOK.requestFocus());
    }

    private void verifyPressed() {

        // certs could be a big collection of unrelated certs, but the VerifyCertificateAction
        // requires a valid chain. Find the selected chain, if not, use the null handling
        // built into VerifyCertificateAction for using the selected alias.
        X509Certificate cert = null;
        X509Certificate[] chain = getSelectedCertificateChain();
        if (chain != null) {
            cert = chain[0];
        }
        new VerifyCertificateAction(kseFrame, cert, chain).actionPerformed(null);
    }

    private DefaultMutableTreeNode createCertificateNodes(X509Certificate[] certs) {
        DefaultMutableTreeNode certsNode = new DefaultMutableTreeNode();

        Set<X509Certificate> originalSet = new TreeSet<>(new X509CertificateComparator());
        Collections.addAll(originalSet, certs);
        Set<X509Certificate> certSet = new TreeSet<>(new X509CertificateComparator());
        Collections.addAll(certSet, certs);

        // first find certs with no issuer in set and add them to the tree
        certSet.stream().filter(cert -> !isIssuerInSet(cert, certSet))
               .forEach(cert -> certsNode.add(new DefaultMutableTreeNode(cert)));
        certSet.removeIf(cert -> !isIssuerInSet(cert, originalSet));

        // then add root certs
        certSet.stream().filter(X509CertUtil::isCertificateSelfSigned)
               .forEach(cert -> certsNode.add(new DefaultMutableTreeNode(cert)));
        certSet.removeIf(X509CertUtil::isCertificateSelfSigned);

        // then attach the other certs to their issuers
        while (!certSet.isEmpty()) {

            List<X509Certificate> toBeRemoved = new ArrayList<>();
            for (X509Certificate cert : certSet) {

                DefaultMutableTreeNode issuerNode = findIssuer(cert, certsNode);

                if (issuerNode != null) {
                    issuerNode.add(new DefaultMutableTreeNode(cert));
                    toBeRemoved.add(cert);
                }
            }
            certSet.removeAll(toBeRemoved);
        }

        return certsNode;
    }

    private DefaultMutableTreeNode findIssuer(X509Certificate cert, DefaultMutableTreeNode node) {
        // If certificate is self-signed then finding an issuer is irrelevant
        if (cert.getIssuerX500Principal().equals(cert.getSubjectX500Principal())) {
            return null;
        }

        if (node.getUserObject() instanceof X509Certificate) {
            X509Certificate possibleIssuerCert = (X509Certificate) node.getUserObject();

            if (X509CertUtil.isIssuedBy(cert, possibleIssuerCert)) {
                return node;
            }
        }

        for (int i = 0; i < node.getChildCount(); i++) {
            DefaultMutableTreeNode issuerNode = findIssuer(cert, (DefaultMutableTreeNode) node.getChildAt(i));

            if (issuerNode != null) {
                return issuerNode;
            }
        }

        return null;
    }

    private boolean isIssuerInSet(X509Certificate cert, Set<X509Certificate> certSet) {
        // Matches on certificate's distinguished name

        // If certificate is self-signed then finding an issuer is irrelevant
        if (cert.getIssuerX500Principal().equals(cert.getSubjectX500Principal())) {
            return false;
        }

        for (X509Certificate possibleIssuer : certSet) {
            if (X509CertUtil.isIssuedBy(cert, possibleIssuer)) {
                return true;
            }
        }

        return false;
    }

    private void expandTree(JTree tree, TreePath parent) {
        TreeNode node = (TreeNode) parent.getLastPathComponent();
        if (node.getChildCount() >= 0) {
            for (Enumeration<?> enumNodes = node.children(); enumNodes.hasMoreElements(); ) {
                TreeNode subNode = (TreeNode) enumNodes.nextElement();
                TreePath path = parent.pathByAddingChild(subNode);
                expandTree(tree, path);
            }
        }

        tree.expandPath(parent);
    }

    private X509Certificate getSelectedCertificate() {
        TreePath[] selections = jtrHierarchy.getSelectionPaths();

        if (selections == null) {
            return null;
        }

        return (X509Certificate) ((DefaultMutableTreeNode) selections[0].getLastPathComponent()).getUserObject();
    }

    private X509Certificate[] getSelectedCertificateChain() {
        TreePath[] selections = jtrHierarchy.getSelectionPaths();

        if (selections == null) {
            return null;
        }

        List<X509Certificate> chain = new ArrayList<>();

        TreePath treePath = selections[0];
        // Halt once the root node is reached since the root TreePath does not have
        // a user object.
        while (treePath.getParentPath() != null) {
            chain.add((X509Certificate) ((DefaultMutableTreeNode) treePath.getLastPathComponent()).getUserObject());
            treePath = treePath.getParentPath();
        }

        return chain.toArray(X509Certificate[]::new);
    }

    private static long getDateDiffInDays(Date startDate, Date endDate) {
        long diffInMillis = endDate.getTime() - startDate.getTime();
        return TimeUnit.DAYS.convert(diffInMillis, TimeUnit.MILLISECONDS);
    }

    private static long getDateDiffInSeconds(Date startDate, Date endDate) {
        long diffInMillis = endDate.getTime() - startDate.getTime();
        return TimeUnit.SECONDS.convert(diffInMillis, TimeUnit.MILLISECONDS);
    }

    private void populateDetails() {
        X509Certificate cert = getSelectedCertificate();

        if (cert == null) {
            jdnSubject.setEnabled(false);
            jdnIssuer.setEnabled(false);
            jbViewPublicKeyDetails.setEnabled(false);
            jcfFingerprint.setEnabled(false);
            jbExtensions.setEnabled(false);
            jbPem.setEnabled(false);
            jbAsn1.setEnabled(false);

            jtfVersion.setText("");
            jdnSubject.setDistinguishedName(null);
            jdnIssuer.setDistinguishedName(null);
            jtfSerialNumberHex.setText("");
            jtfSerialNumberDec.setText("");
            jtfValidFrom.setText("");
            jtfValidUntil.setText("");
            jtfPublicKey.setText("");
            jtfSignatureAlgorithm.setText("");
            jcfFingerprint.setEncodedCertificate(null);
            jtfValidityDays.setText("");
            jpbValidityProgress.setValue(0);
        } else {
            jdnSubject.setEnabled(true);
            jdnIssuer.setEnabled(true);
            jbViewPublicKeyDetails.setEnabled(true);
            jbExtensions.setEnabled(true);
            jbPem.setEnabled(true);
            jbAsn1.setEnabled(true);

            try {
                Date currentDate = new Date();

                Date startDate = cert.getNotBefore();
                Date endDate = cert.getNotAfter();

                boolean notYetValid = currentDate.before(startDate);
                boolean noLongerValid = currentDate.after(endDate);

                jtfVersion.setText(Integer.toString(cert.getVersion()));
                jtfVersion.setCaretPosition(0);

                jdnSubject.setDistinguishedName(X500NameUtils.x500PrincipalToX500Name(cert.getSubjectX500Principal()));

                jdnIssuer.setDistinguishedName(X500NameUtils.x500PrincipalToX500Name(cert.getIssuerX500Principal()));

                jtfSerialNumberHex.setText(X509CertUtil.getSerialNumberAsHex(cert));
                jtfSerialNumberHex.setCaretPosition(0);

                jtfSerialNumberDec.setText(X509CertUtil.getSerialNumberAsDec(cert));
                jtfSerialNumberDec.setCaretPosition(0);

                jtfValidFrom.setText(StringUtils.formatDate(startDate));

                if (notYetValid) {
                    jtfValidFrom.setText(
                            MessageFormat.format(res.getString("DViewCertificate.jtfValidFrom.notyetvalid.text"),
                                                 jtfValidFrom.getText()));
                    jtfValidFrom.setForeground(Color.red);
                } else {
                    jtfValidFrom.setForeground(jtfVersion.getForeground());
                }
                jtfValidFrom.setCaretPosition(0);

                jtfValidUntil.setText(StringUtils.formatDate(endDate));

                if (noLongerValid) {
                    jtfValidUntil.setText(
                            MessageFormat.format(res.getString("DViewCertificate.jtfValidUntil.expired.text"),
                                                 jtfValidUntil.getText()));
                    jtfValidUntil.setForeground(Color.red);
                } else {
                    jtfValidUntil.setForeground(jtfVersion.getForeground());
                }
                jtfValidUntil.setCaretPosition(0);

                KeyInfo keyInfo = KeyPairUtil.getKeyInfo(cert.getPublicKey());
                jtfPublicKey.setText(keyInfo.getAlgorithm());
                Integer keySize = keyInfo.getSize();

                if (keySize != null) {
                    jtfPublicKey.setText(MessageFormat.format(res.getString("DViewCertificate.jtfPublicKey.text"),
                                                              jtfPublicKey.getText(), "" + keySize));
                } else {
                    jtfPublicKey.setText(MessageFormat.format(res.getString("DViewCertificate.jtfPublicKey.text"),
                                                              jtfPublicKey.getText(), "?"));
                }
                if (cert.getPublicKey() instanceof ECPublicKey) {
                    jtfPublicKey.setText(jtfPublicKey.getText() + " (" + keyInfo.getDetailedAlgorithm() + ")");
                }
                long totalSeconds = getDateDiffInSeconds(startDate, endDate);
                long elapsedSeconds = getDateDiffInSeconds(startDate, currentDate);
                double percentUsed = 0;
                if (totalSeconds > 0) {
                    percentUsed = elapsedSeconds > 0 ? ((double) elapsedSeconds / totalSeconds) * 100 : 0;
                    percentUsed = percentUsed > 0 && percentUsed < 1 ? 1 : percentUsed;
                } else {
                    percentUsed = elapsedSeconds > 0 ? 100 : 0;
                }
                jpbValidityProgress.setValue((int) (percentUsed));
                long totalDays = getDateDiffInDays(startDate, endDate);
                long elapsedDays = Math.max(0, Math.min(getDateDiffInDays(startDate, currentDate), totalDays));
                long remainingDays = Math.max(0, Math.min(totalDays - elapsedDays, totalDays));
                jtfValidityDays.setText(MessageFormat.format(res.getString("DViewCertificate.jtfValidityDays.text"),
                        totalDays, elapsedDays, remainingDays));

                jtfPublicKey.setCaretPosition(0);

                jtfSignatureAlgorithm.setText(X509CertUtil.getCertificateSignatureAlgorithm(cert));
                jtfSignatureAlgorithm.setCaretPosition(0);

                byte[] encodedCertificate;
                try {
                    encodedCertificate = cert.getEncoded();
                } catch (CertificateEncodingException ex) {
                    throw new CryptoException(res.getString("DViewCertificate.NoGetEncodedCert.exception.message"), ex);
                }

                jcfFingerprint.setEncodedCertificate(encodedCertificate);

                jcfFingerprint.setFingerprintAlg(preferences.getCertificateFingerprintAlgorithm());

                Set<?> critExts = cert.getCriticalExtensionOIDs();
                Set<?> nonCritExts = cert.getNonCriticalExtensionOIDs();

                if ((critExts != null && !critExts.isEmpty()) || (nonCritExts != null && !nonCritExts.isEmpty())) {
                    jbExtensions.setEnabled(true);
                } else {
                    jbExtensions.setEnabled(false);
                }
            } catch (CryptoException e) {
                DError.displayError(this, e);
                dispose();
            }
        }
    }

    private void pubKeyDetailsPressed() {
        try {
            X509Certificate cert = getSelectedCertificate();

            DViewPublicKey dViewPublicKey = new DViewPublicKey(this,
                                                               res.getString("DViewCertificate.PubKeyDetails.Title"),
                                                               X509CertUtil.getCertificateAlias(cert),
                                                               cert.getPublicKey());
            dViewPublicKey.setLocationRelativeTo(this);
            dViewPublicKey.setVisible(true);
        } catch (CryptoException e) {
            DError.displayError(this, e);
        }
    }

    private void extensionsPressed() {
        X509Certificate cert = getSelectedCertificate();

        DViewExtensions dViewExtensions = new DViewExtensions(this, res.getString("DViewCertificate.Extensions.Title"),
                cert, kseFrame);
        dViewExtensions.setLocationRelativeTo(this);
        dViewExtensions.setVisible(true);
    }

    private void pemEncodingPressed() {
        X509Certificate cert = getSelectedCertificate();

        try {
            DViewPem dViewCertPem = new DViewPem(this, res.getString("DViewCertificate.Pem.Title"), cert);
            dViewCertPem.setLocationRelativeTo(this);
            dViewCertPem.setVisible(true);
        } catch (CryptoException e) {
            DError.displayError(this, e);
        }
    }

    private void asn1DumpPressed() {
        X509Certificate cert = getSelectedCertificate();

        try {
            DViewAsn1Dump dViewAsn1Dump = new DViewAsn1Dump(this, cert);
            dViewAsn1Dump.setLocationRelativeTo(this);
            dViewAsn1Dump.setVisible(true);
        } catch (Asn1Exception | IOException e) {
            DError.displayError(this, e);
        }
    }

    private void importPressed() {
        X509Certificate cert = getSelectedCertificate();
        new ImportTrustedCertificateAction(kseFrame, cert).actionPerformed(null);
    }

    private void exportPressed() {
        X509Certificate[] chain = getSelectedCertificateChain();
        new ExportKeyPairCertificateChainAction(kseFrame, chain).actionPerformed(null);
    }

    private void okPressed() {
        preferences.setCertificateFingerprintAlgorithm(jcfFingerprint.getSelectedFingerprintAlg());
        closeDialog();
    }

    private class X509CertificateComparator implements Comparator<X509Certificate> {

        /* (non-Javadoc)
         * @see java.util.Comparator#compare(java.lang.Object, java.lang.Object)
         */
        @Override
        public int compare(X509Certificate cert1, X509Certificate cert2) {

            // Compare certificates for equality. Where all we care about is if
            // the certificates are equal or not - the order is unimportant
            if (cert1.equals(cert2)) {
                return 0;
            }

            // Compare on subject DN
            int i = cert1.getSubjectX500Principal().toString().compareTo(cert2.getSubjectX500Principal().toString());

            if (i != 0) {
                return i;
            }

            // Compare on issuer DN
            i = cert1.getIssuerX500Principal().toString().compareTo(cert2.getIssuerX500Principal().toString());

            if (i != 0) {
                return i;
            }

            // If all else fails then compare serial numbers - if this is the
            // same and the DNs are the same then it is probably the same certificate anyway
            return cert1.getSerialNumber().subtract(cert2.getSerialNumber()).intValue();
        }
    }

    public static void main(String[] args) throws Exception {
        DialogViewer.prepare();
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", KSE.BC);

        KeyPair caKeyPair = keyGen.genKeyPair();
        X509CertificateGenerator certGen = new X509CertificateGenerator(X509CertificateVersion.VERSION3);
        X509Certificate caCert = certGen.generateSelfSigned(new X500Name("cn=CA"), Date.from(Instant.now()),
                                                            Date.from(Instant.now().plus(3650, ChronoUnit.DAYS)),
                                                            caKeyPair.getPublic(), caKeyPair.getPrivate(),
                                                            SignatureType.SHA224WITHRSAANDMGF1, new BigInteger(
                        Hex.decode("1122334455667788990011223344556677889900")));

        KeyPair eeKeyPair = keyGen.genKeyPair();
        X509Certificate eeCert = certGen.generate(new X500Name("cn=EE"), X500NameUtils.x500PrincipalToX500Name(
                                                          caCert.getSubjectX500Principal()), Date.from(Instant.now()),
                                                  Date.from(Instant.now().plus(365, ChronoUnit.DAYS)),
                                                  eeKeyPair.getPublic(), eeKeyPair.getPrivate(),
                                                  SignatureType.SHA224WITHRSAANDMGF1, new BigInteger(
                        Hex.decode("0011223344556677889900112233445566778899")));

        X509Certificate[] certs = new X509Certificate[] { eeCert, caCert };

        DViewCertificate dialog = new DViewCertificate(new JFrame(), "Title", certs, new KseFrame(),
                                                       IMPORT_EXPORT);
        DialogViewer.run(dialog);
    }
}
