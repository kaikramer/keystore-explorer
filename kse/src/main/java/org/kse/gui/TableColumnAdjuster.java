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

import static javax.swing.JTable.AUTO_RESIZE_NEXT_COLUMN;

import java.awt.Component;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.event.ComponentListener;
import java.beans.PropertyChangeEvent;
import java.beans.PropertyChangeListener;
import java.util.ArrayList;
import java.util.List;

import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.event.ChangeEvent;
import javax.swing.event.ListSelectionEvent;
import javax.swing.event.TableColumnModelEvent;
import javax.swing.event.TableColumnModelListener;
import javax.swing.event.TableModelEvent;
import javax.swing.event.TableModelListener;
import javax.swing.table.TableCellRenderer;
import javax.swing.table.TableColumn;
import javax.swing.table.TableModel;

import org.kse.gui.ColumnWidthCalculator.Column;

/*
 * Class to manage the widths of columns in a table.
 *
 * The widths are calculated from the content of the columns and the width of the table whenever the content or the
 * width of the table changes. After the user has changed the width of a column manually, the widths are only
 * calculated again when the content of the table changes.
 *
 * Original version: https://tips4java.wordpress.com/2008/11/10/table-column-adjuster/
 */
public class TableColumnAdjuster implements PropertyChangeListener, TableModelListener {
    private static final String CLIENT_PROPERTY = TableColumnAdjuster.class.getName();

    private static final int iFontSize = ColumnWidthCalculator.unit(LnfUtil.getDefaultFontSize());

    // Additional spacing added to the column width
    private static final int SPACING = iFontSize * 2;

    // Spacing that is kept if the content of columns has to be truncated
    private static final int MIN_SPACING = iFontSize / 2;

    // Columns with free text are not shortened below this width as long as other columns are shown completely
    private static final int MIN_FREE_TEXT_WIDTH = iFontSize * 10;

    private final JTable table;
    private final KeyStoreTableColumns keyStoreTableColumns;

    private List<Column> columns = new ArrayList<>();
    private boolean adjusting;
    private boolean adjustedByUser;

    private final ComponentListener resizeListener = new ComponentAdapter() {
        @Override
        public void componentResized(ComponentEvent e) {
            if (!adjustedByUser) {
                updateColumnWidths();
            }
        }
    };

    private final TableColumnModelListener columnListener = new TableColumnModelListener() {
        @Override
        public void columnMarginChanged(ChangeEvent e) {
            // the header only has a resizing column while the user drags the border of a column
            if (!adjusting && table.getTableHeader().getResizingColumn() != null) {
                adjustedByUser = true;
            }
        }

        @Override
        public void columnAdded(TableColumnModelEvent e) {
        }

        @Override
        public void columnRemoved(TableColumnModelEvent e) {
        }

        @Override
        public void columnMoved(TableColumnModelEvent e) {
        }

        @Override
        public void columnSelectionChanged(ListSelectionEvent e) {
        }
    };

    /*
     * Specify the table, replaces a column adjuster that was created for the table before
     */
    public TableColumnAdjuster(JTable table, KeyStoreTableColumns keyStoreTableColumns) {
        this.table = table;
        this.keyStoreTableColumns = keyStoreTableColumns;

        Object previous = table.getClientProperty(CLIENT_PROPERTY);
        if (previous instanceof TableColumnAdjuster) {
            ((TableColumnAdjuster) previous).removeListeners();
        }
        table.putClientProperty(CLIENT_PROPERTY, this);

        // a manual adjustment of a column by the user changes the width of the next column only
        table.setAutoResizeMode(AUTO_RESIZE_NEXT_COLUMN);

        table.addPropertyChangeListener(this);
        table.getModel().addTableModelListener(this);
        table.addComponentListener(resizeListener);
        table.getColumnModel().addColumnModelListener(columnListener);
    }

    private void removeListeners() {
        table.removePropertyChangeListener(this);
        table.getModel().removeTableModelListener(this);
        table.removeComponentListener(resizeListener);
        table.getColumnModel().removeColumnModelListener(columnListener);
    }

    private boolean isActive() {
        return table.getClientProperty(CLIENT_PROPERTY) == this;
    }

    /*
     * Adjust the widths of all the columns in the table
     */
    public void adjustColumns() {
        adjustedByUser = false;

        columns = new ArrayList<>();
        for (int i = 0; i < table.getColumnCount(); i++) {
            TableColumn tableColumn = table.getColumnModel().getColumn(i);
            if (tableColumn.getResizable()) {
                int width = Math.max(getColumnHeaderWidth(i), getColumnDataWidth(i));
                columns.add(new Column(width, true, isFreeText(i)));
            } else {
                columns.add(new Column(tableColumn.getPreferredWidth(), false, false));
            }
        }

        updateColumnWidths();
    }

    /*
     * Calculate the widths of the columns for the current width of the table
     */
    private void updateColumnWidths() {
        if (columns.size() != table.getColumnCount()) {
            return;
        }

        int availableWidth = table.getWidth();
        if (availableWidth <= 0) {
            // table has not been laid out yet, widths are calculated again as soon as it gets its size
            availableWidth = columns.stream().mapToInt(c -> c.contentWidth() + (c.resizable() ? SPACING : 0)).sum();
        }

        int[] widths = ColumnWidthCalculator.calculate(columns, availableWidth, SPACING, MIN_SPACING,
                                                       MIN_FREE_TEXT_WIDTH);

        // the table sets the widths of the columns to their preferred widths if these fit exactly
        adjusting = true;
        try {
            table.getTableHeader().setResizingColumn(null);
            for (int i = 0; i < widths.length; i++) {
                TableColumn tableColumn = table.getColumnModel().getColumn(i);
                if (tableColumn.getResizable()) {
                    tableColumn.setPreferredWidth(widths[i]);
                }
            }
        } finally {
            adjusting = false;
        }
    }

    /*
     * Calculated the width based on the column name
     */
    private int getColumnHeaderWidth(int column) {
        TableColumn tableColumn = table.getColumnModel().getColumn(column);
        Object value = tableColumn.getHeaderValue();
        TableCellRenderer renderer = tableColumn.getHeaderRenderer();

        if (renderer == null) {
            renderer = table.getTableHeader().getDefaultRenderer();
        }

        Component c = renderer.getTableCellRendererComponent(table, value, false, false, -1, column);
        return c.getPreferredSize().width;
    }

    /*
     * Calculate the width based on the widest cell renderer for the given column.
     */
    private int getColumnDataWidth(int column) {
        int preferredWidth = 0;

        for (int row = 0; row < table.getRowCount(); row++) {
            preferredWidth = Math.max(preferredWidth, getCellDataWidth(row, column));
        }

        return preferredWidth;
    }

    /*
     * Get the preferred width for the specified cell
     */
    private int getCellDataWidth(int row, int column) {
        TableCellRenderer cellRenderer = table.getCellRenderer(row, column);
        Component c = table.prepareRenderer(cellRenderer, row, column);
        return c.getPreferredSize().width + table.getIntercellSpacing().width;
    }

    /*
     * Does the column contain text of arbitrary length?
     */
    private boolean isFreeText(int column) {
        KeyStoreTableColumns c = keyStoreTableColumns;

        // the index of a column that is not enabled is the index of another column
        return (c.getEnableEntryName() && column == c.colIndexEntryName())
               || (c.getEnableIssuerDN() && column == c.colIndexIssuerDN())
               || (c.getEnableSubjectDN() && column == c.colIndexSubjectDN())
               || (c.getEnableIssuerCN() && column == c.colIndexIssuerCN())
               || (c.getEnableSubjectCN() && column == c.colIndexSubjectCN())
               || (c.getEnableIssuerO() && column == c.colIndexIssuerO())
               || (c.getEnableSubjectO() && column == c.colIndexSubjectO());
    }

    @Override
    public void propertyChange(PropertyChangeEvent e) {
        // When the TableModel changes we need to update the listeners and column widths
        if ("model".equals(e.getPropertyName())) {
            TableModel model = (TableModel) e.getOldValue();
            model.removeTableModelListener(this);

            model = (TableModel) e.getNewValue();
            model.addTableModelListener(this);
            adjustColumns();
        }
    }

    @Override
    public void tableChanged(final TableModelEvent e) {
        // Needed when table is sorted.
        SwingUtilities.invokeLater(() -> {
            if (isActive()) {
                adjustColumns();
            }
        });
    }
}
