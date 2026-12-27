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
package org.kse.gui.crypto.generalname;

import java.awt.Container;
import java.util.ResourceBundle;

import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JPanel;
import javax.swing.JTextField;

import org.bouncycastle.asn1.x509.GeneralName;
import org.kse.crypto.x509.GeneralNameUtil;
import org.kse.gui.CursorUtil;

import net.miginfocom.swing.MigLayout;
import org.kse.gui.util.KseIcon;

/**
 * Component to edit a general name.
 */
public class JGeneralName extends JPanel {
    private static final long serialVersionUID = 1L;

    private static ResourceBundle res = ResourceBundle.getBundle("org/kse/gui/crypto/generalname/resources");

    private JTextField jtfGeneralName;
    private JButton jbEditGeneralName;
    private JButton jbClearGeneralName;

    private String title;
    private GeneralName generalName;

    /**
     * Construct a JGeneralName.
     *
     * @param title Title of edit dialog
     */
    public JGeneralName(String title) {
        this.title = title;
        initComponents();
    }

    private void initComponents() {
        jtfGeneralName = new JTextField(40);
        jtfGeneralName.setEditable(false);

        Icon editIcon = new KseIcon(getClass().getResource("images/edit_general_nm.png"));
        jbEditGeneralName = new JButton(editIcon);
        jbEditGeneralName.setToolTipText(res.getString("JGeneralName.jbEditGeneralName.tooltip"));
        jbEditGeneralName.addActionListener(evt -> {
            try {
                CursorUtil.setCursorBusy(JGeneralName.this);
                editGeneralName();
            } finally {
                CursorUtil.setCursorFree(JGeneralName.this);
            }
        });

        Icon clearIcon = new KseIcon(getClass().getResource("images/clear_general_nm.png"));
        jbClearGeneralName = new JButton(clearIcon);
        jbClearGeneralName.setToolTipText(res.getString("JGeneralName.jbClearGeneralName.tooltip"));
        jbClearGeneralName.addActionListener(evt -> {
            try {
                CursorUtil.setCursorBusy(JGeneralName.this);
                clearGeneralName();
            } finally {
                CursorUtil.setCursorFree(JGeneralName.this);
            }
        });

        setLayout(new MigLayout("insets 0, fill", "[]", "[]"));
        add(jtfGeneralName, "growx, pushx");
        add(jbEditGeneralName, "");
        add(jbClearGeneralName, "");

        populate();
    }

    /**
     * Get general name.
     *
     * @return General name, or null if none chosen
     */
    public GeneralName getGeneralName() {
        return generalName;
    }

    /**
     * Set general name.
     *
     * @param generalName General name
     */
    public void setGeneralName(GeneralName generalName) {
        this.generalName = generalName;
        populate();
    }

    /**
     * Sets whether or not the component is enabled.
     *
     * @param enabled True if this component should be enabled, false otherwise
     */
    @Override
    public void setEnabled(boolean enabled) {
        jbEditGeneralName.setEnabled(enabled);
        jbClearGeneralName.setEnabled(enabled);
    }

    /**
     * Set component's tooltip text.
     *
     * @param toolTipText Tooltip text
     */
    @Override
    public void setToolTipText(String toolTipText) {
        super.setToolTipText(toolTipText);
        jtfGeneralName.setToolTipText(toolTipText);
    }

    private void populate() {
        if (generalName != null) {
            jtfGeneralName.setText(GeneralNameUtil.safeToString(generalName, false));
            jbClearGeneralName.setEnabled(true);
        } else {
            jtfGeneralName.setText("");
            jbClearGeneralName.setEnabled(false);
        }

        jtfGeneralName.setCaretPosition(0);
    }

    private void editGeneralName() {
        Container container = getTopLevelAncestor();

        DGeneralNameChooser dGeneralNameChooser = null;

        if (container instanceof JDialog) {
            dGeneralNameChooser = new DGeneralNameChooser((JDialog) container, title, generalName);
        } else {
            dGeneralNameChooser = new DGeneralNameChooser((JFrame) container, title, generalName);
        }
        dGeneralNameChooser.setLocationRelativeTo(container);
        dGeneralNameChooser.setVisible(true);

        GeneralName newGeneralName = dGeneralNameChooser.getGeneralName();

        if (newGeneralName == null) {
            return;
        }

        setGeneralName(newGeneralName);
    }

    private void clearGeneralName() {
        setGeneralName(null);
    }
}
