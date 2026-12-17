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

import java.awt.AWTEvent;
import java.awt.Component;
import java.awt.Container;
import java.awt.EventQueue;
import java.awt.Graphics2D;
import java.awt.Toolkit;
import java.awt.event.ComponentEvent;
import java.awt.event.InvocationEvent;
import java.awt.image.BufferedImage;
import java.util.ArrayList;
import java.util.List;
import java.util.ResourceBundle;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import javax.swing.BorderFactory;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.LookAndFeel;
import javax.swing.ScrollPaneConstants;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.table.TableCellRenderer;
import javax.swing.table.TableColumn;
import javax.swing.table.TableRowSorter;

import org.kse.gui.table.TableUtil;
import org.kse.gui.table.ToolTipTable;
import org.kse.utilities.history.KeyStoreHistory;

/**
 * Builds the keystore table the same way as {@link KseFrame} does and measures the resulting column widths.
 * <p>
 * The table is not shown in a window. Without a window Swing does not lay out components on its own. The harness
 * therefore lays out the table at the points where Swing does it in the application.
 * {@link TableColumnAdjusterWindowTest} checks that the result is the same as in the application.
 * </p>
 */
final class KeyStoreTableHarness {
    private static final ResourceBundle res = ResourceBundle.getBundle("org/kse/gui/resources");

    private static final int HEIGHT = 400;
    private static final int EXPIRY_WARN_DAYS = 30;

    private static final Set<String> FREE_TEXT_COLUMNS =
            Stream.of("NameColumn", "SubjectDNColumn", "IssuerDNColumn", "SubjectCNColumn", "IssuerCNColumn",
                      "SubjectOColumn", "IssuerOColumn")
                  .map(key -> res.getString("KeyStoreTableModel." + key))
                  .collect(Collectors.toSet());

    /**
     * The first keystore that is opened is laid out differently than further keystores, see
     * {@link KseFrame#addKeyStoreHistory(KeyStoreHistory)}: the tabbed pane is only added to the window when the
     * first keystore is opened.
     */
    enum Tab {
        FIRST,
        ADDITIONAL
    }

    /**
     * Measured state of one table column.
     *
     * @param name         Header text
     * @param width        Actual width of the column
     * @param headerWidth  Width the header needs to be shown completely
     * @param contentWidth Width the widest cell needs to be shown completely
     * @param resizable    False for the fixed icon columns
     * @param freeText     True for columns with text of arbitrary length (entry name, DNs, ...)
     * @param minWidth     Minimum width set for the column
     * @param maxWidth     Maximum width set for the column
     */
    record Column(String name, int width, int headerWidth, int contentWidth, boolean resizable, boolean freeText,
                  int minWidth, int maxWidth) {

        /** Width that is required to show header and content without truncation. */
        int neededWidth() {
            return Math.max(headerWidth, contentWidth);
        }

        /** Number of pixels that are missing to show header and content completely. */
        int truncated() {
            return Math.max(0, neededWidth() - width);
        }

        /** Number of pixels the column is wider than required. */
        int unused() {
            return Math.max(0, width - neededWidth());
        }
    }

    /**
     * Measured state of the table.
     *
     * @param viewportWidth Width that is available for the table
     * @param tableWidth    Actual width of the table
     * @param columns       The columns in view order
     */
    record Result(int viewportWidth, int tableWidth, List<Column> columns) {
        int totalColumnWidth() {
            return columns.stream().mapToInt(Column::width).sum();
        }

        int totalNeededWidth() {
            return columns.stream().mapToInt(c -> c.resizable() ? c.neededWidth() : c.width()).sum();
        }

        List<Column> resizableColumns() {
            return columns.stream().filter(Column::resizable).collect(Collectors.toList());
        }
    }

    private static final LayoutQueue LAYOUT_QUEUE = new LayoutQueue();
    private static LookAndFeel previousLnf;

    private final KeyStoreHistory history;
    private KeyStoreTableModel model;
    private JTable table;
    private JScrollPane scrollPane;

    private KeyStoreTableHarness(KeyStoreHistory history) {
        this.history = history;
    }

    /**
     * Install the look and feel of the application. Must be called before {@link TableColumnAdjuster} is loaded as
     * it reads the font size only once.
     */
    static void installLnf() throws Exception {
        onEdt(() -> {
            previousLnf = UIManager.getLookAndFeel();
            UIManager.setLookAndFeel(LnfUtil.getDefaultLnf());
            return null;
        });
    }

    static void restoreLnf() throws Exception {
        onEdt(() -> {
            UIManager.setLookAndFeel(previousLnf);
            return null;
        });
    }

    /**
     * Open a keystore in a new table, like {@link KseFrame#addKeyStoreHistory(KeyStoreHistory)}.
     *
     * @param history The keystore to show
     * @param columns The enabled columns
     * @param width   Width of the scroll pane containing the table
     * @param tab     Whether the keystore is the first one that is opened
     */
    static KeyStoreTableHarness open(KeyStoreHistory history, KeyStoreTableColumns columns, int width, Tab tab)
            throws Exception {
        KeyStoreTableHarness harness = new KeyStoreTableHarness(history);
        // must be a separate event, the queue only handles events that are dispatched after it was installed
        onEdt(() -> {
            LAYOUT_QUEUE.install();
            return null;
        });
        onEdt(() -> {
            harness.createTable(columns);
            LAYOUT_QUEUE.scrollPane = harness.scrollPane;

            // as in the application, the columns are adjusted before the table has been laid out for the first time
            harness.model.load(history);
            new TableColumnAdjuster(harness.table, columns).adjustColumns();

            if (tab == Tab.ADDITIONAL) {
                // a new tab of the already visible tabbed pane is laid out once before it gets its size
                layout(harness.scrollPane);
            }
            harness.scrollPane.setSize(width, HEIGHT);
            return null;
        });
        waitForEvents();
        return harness;
    }

    private void createTable(KeyStoreTableColumns columns) {
        model = new KeyStoreTableModel(columns, EXPIRY_WARN_DAYS);
        table = new ToolTipTable(model);
        table.setRowSorter(new TableRowSorter<>(model));
        table.setShowGrid(false);
        table.getTableHeader().setReorderingAllowed(false);
        table.setRowHeight(Math.max(18, table.getRowHeight()));
        TableUtil.addCustomRenderers(table, columns);
        TableUtil.setColumnsToIconSize(table, 0, 1, 2);

        table.setOpaque(true);
        table.setFillsViewportHeight(true);
        scrollPane = PlatformUtil.createScrollPane(ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
                                                   ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        scrollPane.setViewportView(table);
        // normally done by the table itself as soon as it is shown in a window
        scrollPane.setColumnHeaderView(table.getTableHeader());
        scrollPane.setBorder(BorderFactory.createEtchedBorder());
    }

    /**
     * Change the width of the scroll pane, like a user resizing the window.
     */
    void resize(int width) throws Exception {
        onEdt(() -> {
            scrollPane.setSize(width, HEIGHT);
            return null;
        });
        waitForEvents();
    }

    /**
     * Load the keystore again, like {@link KseFrame#updateControls(boolean)} does after a change of the keystore.
     */
    void reload() throws Exception {
        onEdt(() -> {
            model.load(history);
            return null;
        });
        waitForEvents();
    }

    /**
     * Show other columns, like {@link KseFrame#redrawKeyStores} does after a change of the settings.
     */
    void changeColumns(KeyStoreTableColumns columns) throws Exception {
        onEdt(() -> {
            model = new KeyStoreTableModel(columns, EXPIRY_WARN_DAYS);
            model.load(history);
            table.setModel(model);

            table.setRowSorter(new TableRowSorter<>(model));
            TableUtil.setColumnsToIconSize(table, 0, 1, 2);
            TableUtil.addCustomRenderers(table, columns);

            new TableColumnAdjuster(table, columns).adjustColumns();
            return null;
        });
        waitForEvents();
    }

    /**
     * Change the width of a column, like a user dragging the border of the column header.
     */
    void dragColumn(int column, int width) throws Exception {
        TableColumn tableColumn = table.getColumnModel().getColumn(column);
        onEdt(() -> {
            table.getTableHeader().setResizingColumn(tableColumn);
            tableColumn.setWidth(width);
            return null;
        });
        waitForEvents();
        onEdt(() -> {
            table.getTableHeader().setResizingColumn(null);
            return null;
        });
        waitForEvents();
    }

    Result measure() throws Exception {
        return onEdt(() -> measure(table));
    }

    /**
     * Measure the columns of a keystore table.
     */
    static Result measure(JTable table) {
        List<Column> columns = new ArrayList<>();
        for (int i = 0; i < table.getColumnCount(); i++) {
            TableColumn column = table.getColumnModel().getColumn(i);
            String name = String.valueOf(column.getHeaderValue());
            columns.add(new Column(name, column.getWidth(), headerWidth(table, i), contentWidth(table, i),
                                   column.getResizable(), FREE_TEXT_COLUMNS.contains(name), column.getMinWidth(),
                                   column.getMaxWidth()));
        }
        return new Result(table.getParent().getWidth(), table.getWidth(), columns);
    }

    /**
     * Render the table into an image.
     */
    BufferedImage paint() throws Exception {
        return onEdt(() -> {
            BufferedImage image = new BufferedImage(scrollPane.getWidth(), scrollPane.getHeight(),
                                                    BufferedImage.TYPE_INT_RGB);
            Graphics2D g = image.createGraphics();
            scrollPane.printAll(g);
            g.dispose();
            return image;
        });
    }

    private static int headerWidth(JTable table, int column) {
        TableColumn tableColumn = table.getColumnModel().getColumn(column);
        TableCellRenderer renderer = tableColumn.getHeaderRenderer();
        if (renderer == null) {
            renderer = table.getTableHeader().getDefaultRenderer();
        }
        Component c = renderer.getTableCellRendererComponent(table, tableColumn.getHeaderValue(), false, false, -1,
                                                             column);
        return c.getPreferredSize().width;
    }

    private static int contentWidth(JTable table, int column) {
        int width = 0;
        for (int row = 0; row < table.getRowCount(); row++) {
            Component c = table.prepareRenderer(table.getCellRenderer(row, column), row, column);
            width = Math.max(width, c.getPreferredSize().width + table.getIntercellSpacing().width);
        }
        return width;
    }

    /**
     * Wait until all queued events have been processed.
     */
    static void waitForEvents() throws Exception {
        // exceptions in events queued by the code under test would otherwise only be printed
        AtomicReference<Throwable> eventError = new AtomicReference<>();
        onEdt(() -> {
            Thread.currentThread().setUncaughtExceptionHandler((thread, e) -> eventError.compareAndSet(null, e));
            return null;
        });
        AWTEvent pending = null;
        for (int i = 0; i < 20; i++) {
            pending = onEdt(() -> Toolkit.getDefaultToolkit().getSystemEventQueue().peekEvent());
            if (eventError.get() != null) {
                throw new IllegalStateException("Exception while adjusting columns", eventError.get());
            }
            if (pending == null) {
                return;
            }
        }
        throw new IllegalStateException("Table did not settle, events are still being queued: " + pending);
    }

    private static void layout(Container container) {
        container.doLayout();
        for (Component child : container.getComponents()) {
            if (child instanceof Container) {
                layout((Container) child);
            }
        }
    }

    static <T> T onEdt(Callable<T> callable) throws Exception {
        AtomicReference<T> result = new AtomicReference<>();
        AtomicReference<Exception> exception = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            try {
                result.set(callable.call());
            } catch (Exception e) {
                exception.set(e);
            }
        });
        if (exception.get() != null) {
            throw exception.get();
        }
        return result.get();
    }

    /**
     * Event queue that lays out the table of the current harness after every event. In a window Swing does the
     * same: components that were changed by an event are laid out before events are processed that were queued
     * later.
     */
    private static final class LayoutQueue extends EventQueue {
        private boolean installed;
        private JScrollPane scrollPane;

        void install() {
            if (!installed) {
                Toolkit.getDefaultToolkit().getSystemEventQueue().push(this);
                installed = true;
            }
        }

        @Override
        protected void dispatchEvent(AWTEvent event) {
            super.dispatchEvent(event);
            if ((event instanceof InvocationEvent || event instanceof ComponentEvent) && scrollPane != null) {
                layout(scrollPane);
            }
        }
    }
}
