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
package org.kse.gui.crypto.policyinformation;

import java.awt.Container;
import java.util.ResourceBundle;

import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JPanel;
import javax.swing.JTextField;

import org.bouncycastle.asn1.x509.UserNotice;
import org.kse.crypto.x509.PolicyInformationUtil;
import org.kse.gui.CursorUtil;

import net.miginfocom.swing.MigLayout;
import org.kse.gui.util.KseIcon;

/**
 * Component to edit a user notice.
 */
public class JUserNotice extends JPanel {
    private static final long serialVersionUID = 1L;

    private static ResourceBundle res = ResourceBundle.getBundle("org/kse/gui/crypto/policyinformation/resources");

    private JTextField jtfUserNotice;
    private JButton jbEditUserNotice;
    private JButton jbClearUserNotice;

    private String title;
    private UserNotice userNotice;

    /**
     * Construct a JUserNotice.
     *
     * @param title Title of edit dialog
     */
    public JUserNotice(String title) {
        this.title = title;
        initComponents();
    }

    private void initComponents() {
        jtfUserNotice = new JTextField(20);
        jtfUserNotice.setEditable(false);

        Icon editIcon = new KseIcon(getClass().getResource("images/edit_user_notice.png"));
        jbEditUserNotice = new JButton(editIcon);
        jbEditUserNotice.setToolTipText(res.getString("JUserNotice.jbEditUserNotice.tooltip"));
        jbEditUserNotice.addActionListener(evt -> {
            try {
                CursorUtil.setCursorBusy(JUserNotice.this);
                editUserNotice();
            } finally {
                CursorUtil.setCursorFree(JUserNotice.this);
            }
        });

        Icon clearIcon = new KseIcon(getClass().getResource("images/clear_user_notice.png"));
        jbClearUserNotice = new JButton(clearIcon);
        jbClearUserNotice.setToolTipText(res.getString("JUserNotice.jbClearUserNotice.tooltip"));
        jbClearUserNotice.addActionListener(evt -> {
            try {
                CursorUtil.setCursorBusy(JUserNotice.this);
                clearUserNotice();
            } finally {
                CursorUtil.setCursorFree(JUserNotice.this);
            }
        });

        setLayout(new MigLayout("insets 0, fill", "[]", "[]"));
        add(jtfUserNotice, "growx, pushx");
        add(jbEditUserNotice, "");
        add(jbClearUserNotice, "");

        populate();
    }

    /**
     * Get user notice.
     *
     * @return User notice, or null if none chosen
     */
    public UserNotice getUserNotice() {
        return userNotice;
    }

    /**
     * Set user notice.
     *
     * @param userNotice User notice
     */
    public void setUserNotice(UserNotice userNotice) {
        this.userNotice = userNotice;
        populate();
    }

    /**
     * Sets whether or not the component is enabled.
     *
     * @param enabled True if this component should be enabled, false otherwise
     */
    @Override
    public void setEnabled(boolean enabled) {
        jbEditUserNotice.setEnabled(enabled);
        jbClearUserNotice.setEnabled(enabled);
    }

    /**
     * Set component's tooltip text.
     *
     * @param toolTipText Tooltip text
     */
    @Override
    public void setToolTipText(String toolTipText) {
        super.setToolTipText(toolTipText);
        jtfUserNotice.setToolTipText(toolTipText);
    }

    private void populate() {
        if (userNotice != null) {
            jtfUserNotice.setText(PolicyInformationUtil.toString(userNotice));
            jbClearUserNotice.setEnabled(true);
        } else {
            jtfUserNotice.setText("");
            jbClearUserNotice.setEnabled(false);
        }

        jtfUserNotice.setCaretPosition(0);
    }

    private void editUserNotice() {
        Container container = getTopLevelAncestor();

        DUserNoticeChooser dUserNoticeChooser = null;

        if (container instanceof JDialog) {
            dUserNoticeChooser = new DUserNoticeChooser((JDialog) container, title, userNotice);
        } else {
            dUserNoticeChooser = new DUserNoticeChooser((JFrame) container, title, userNotice);
        }
        dUserNoticeChooser.setLocationRelativeTo(container);
        dUserNoticeChooser.setVisible(true);

        UserNotice newUserNotice = dUserNoticeChooser.getUserNotice();

        if (newUserNotice == null) {
            return;
        }

        setUserNotice(newUserNotice);
    }

    private void clearUserNotice() {
        setUserNotice(null);
    }
}
