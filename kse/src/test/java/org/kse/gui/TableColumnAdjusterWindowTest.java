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

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.kse.gui.KeyStoreTableHarness.onEdt;
import static org.kse.gui.TableColumnAdjusterTest.widths;

import java.awt.GraphicsEnvironment;
import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import javax.swing.JFrame;
import javax.swing.JTable;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.kse.gui.KeyStoreTableFixture.Content;
import org.kse.gui.KeyStoreTableHarness.Tab;
import org.kse.gui.TableColumnAdjusterTest.ColumnSet;
import org.kse.gui.preferences.PreferencesManager;
import org.kse.utilities.history.KeyStoreHistory;

/**
 * Checks that the window-less table used by {@link TableColumnAdjusterTest} gets the same column widths as the
 * keystore table in the main window of the application.
 * <p>
 * The test opens the main window of the application and needs a display. It is tagged with {@value #WINDOW_TAG},
 * excluded from the normal test run and executed by the Gradle task <code>columnWidthWindowCheck</code>, which also
 * makes sure that the settings of the user are not used.
 * </p>
 */
@Tag(TableColumnAdjusterWindowTest.WINDOW_TAG)
class TableColumnAdjusterWindowTest {
    static final String WINDOW_TAG = "columnWindow";

    private static final int HEIGHT = 450;

    /**
     * Column widths after one step of the test.
     */
    record Step(String name, int scrollPaneWidth, List<Integer> widths) {
        @Override
        public String toString() {
            return String.format("%n%s at %d px: %s", name, scrollPaneWidth, widths);
        }
    }

    static Stream<Arguments> scenarios() {
        return Stream.of(Arguments.of(Content.EMPTY, ColumnSet.DEFAULT, 900),
                         Arguments.of(Content.MIXED_KEYS, ColumnSet.DEFAULT, 500),
                         Arguments.of(Content.MIXED_KEYS, ColumnSet.DEFAULT, 900),
                         Arguments.of(Content.WIDEST_NOT_LAST, ColumnSet.DEFAULT, 900),
                         Arguments.of(Content.MIXED_KEYS, ColumnSet.NAME_ONLY, 900),
                         Arguments.of(Content.MIXED_KEYS, ColumnSet.WITHOUT_NAME, 900),
                         Arguments.of(Content.LONG_DNS, ColumnSet.DISTINGUISHED_NAMES, 900),
                         Arguments.of(Content.LONG_ALIAS, ColumnSet.KEY_IDENTIFIERS, 1200),
                         Arguments.of(Content.MIXED_KEYS, ColumnSet.ALL, 1200));
    }

    @BeforeAll
    static void setUp() throws Exception {
        assumeFalse(GraphicsEnvironment.isHeadless(), "needs a display");
        String configDir = System.getenv("KSE_CONFIG_DIR");
        assumeTrue(configDir != null && new File(configDir, "config.json").exists(),
                   "must not use the settings of the user, run with the Gradle task columnWidthWindowCheck");
        KeyStoreTableHarness.installLnf();
    }

    @AfterAll
    static void restoreLnf() throws Exception {
        if (!GraphicsEnvironment.isHeadless()) {
            KeyStoreTableHarness.restoreLnf();
        }
    }

    @ParameterizedTest(name = "{0}-{1}-{2}")
    @MethodSource("scenarios")
    void applicationGivesSameWidths(Content content, ColumnSet columnSet, int width) throws Exception {
        KeyStoreHistory first = KeyStoreTableFixture.history(content);
        KeyStoreHistory additional = KeyStoreTableFixture.newHistory(content);

        // the window system may not give the window the requested size, so the actual sizes are used for comparison
        List<Step> inApplication = new ArrayList<>();
        KseFrame kseFrame = onEdt(() -> {
            PreferencesManager.getPreferences().setKeyStoreTableColumns(columnSet.create());
            KseFrame frame = new KseFrame();
            frame.getUnderlyingFrame().setSize(width, HEIGHT);
            frame.getUnderlyingFrame().setVisible(true);
            return frame;
        });
        try {
            settle(kseFrame);
            onEdt(() -> {
                kseFrame.addKeyStoreHistory(first);
                return null;
            });
            inApplication.add(step("first keystore opened", kseFrame));
            onEdt(() -> {
                kseFrame.updateControls(true);
                return null;
            });
            inApplication.add(step("first keystore reloaded", kseFrame));
            resize(kseFrame, width + 300);
            inApplication.add(step("window made wider", kseFrame));
            resize(kseFrame, width - 200);
            inApplication.add(step("window made narrower", kseFrame));
            resize(kseFrame, width);
            onEdt(() -> {
                kseFrame.addKeyStoreHistory(additional);
                return null;
            });
            inApplication.add(step("additional keystore opened", kseFrame));
            onEdt(() -> {
                kseFrame.updateControls(true);
                return null;
            });
            inApplication.add(step("additional keystore reloaded", kseFrame));
        } finally {
            onEdt(() -> {
                kseFrame.getUnderlyingFrame().dispose();
                return null;
            });
        }

        List<Step> withoutWindow = new ArrayList<>();
        KeyStoreTableHarness harness = KeyStoreTableHarness.open(first, columnSet.create(),
                                                                 inApplication.get(0).scrollPaneWidth(), Tab.FIRST);
        withoutWindow.add(step(inApplication.get(0), harness));
        harness.reload();
        withoutWindow.add(step(inApplication.get(1), harness));
        harness.resize(inApplication.get(2).scrollPaneWidth());
        withoutWindow.add(step(inApplication.get(2), harness));
        harness.resize(inApplication.get(3).scrollPaneWidth());
        withoutWindow.add(step(inApplication.get(3), harness));

        harness = KeyStoreTableHarness.open(additional, columnSet.create(),
                                            inApplication.get(4).scrollPaneWidth(), Tab.ADDITIONAL);
        withoutWindow.add(step(inApplication.get(4), harness));
        harness.reload();
        withoutWindow.add(step(inApplication.get(5), harness));

        assertThat(withoutWindow).as("column widths without window compared to the application")
                                 .isEqualTo(inApplication);
    }

    private static Step step(String name, KseFrame kseFrame) throws Exception {
        settle(kseFrame);
        return onEdt(() -> {
            JTable table = kseFrame.getActiveKeyStoreTable();
            return new Step(name, table.getParent().getParent().getWidth(),
                            widths(KeyStoreTableHarness.measure(table)));
        });
    }

    private static Step step(Step inApplication, KeyStoreTableHarness harness) throws Exception {
        return new Step(inApplication.name(), inApplication.scrollPaneWidth(), widths(harness.measure()));
    }

    private static void resize(KseFrame kseFrame, int width) throws Exception {
        onEdt(() -> {
            kseFrame.getUnderlyingFrame().setSize(width, HEIGHT);
            return null;
        });
        settle(kseFrame);
    }

    /**
     * Wait until the window does not change anymore. Events from the window system arrive with a delay.
     */
    private static void settle(KseFrame kseFrame) throws Exception {
        String previous = null;
        for (int i = 0; i < 50; i++) {
            Thread.sleep(100);
            KeyStoreTableHarness.waitForEvents();
            String state = onEdt(() -> {
                JFrame frame = kseFrame.getUnderlyingFrame();
                JTable table = kseFrame.getActiveKeyStoreTable();
                return frame.isShowing() + " " + frame.getSize() + " "
                       + (table == null ? "" : table.getSize() + " " + widths(KeyStoreTableHarness.measure(table)));
            });
            if (state.equals(previous)) {
                return;
            }
            previous = state;
        }
        throw new IllegalStateException("Window did not settle: " + previous);
    }
}
