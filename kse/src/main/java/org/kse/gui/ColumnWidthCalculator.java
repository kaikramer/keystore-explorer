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

import java.util.List;
import java.util.function.IntUnaryOperator;
import java.util.function.Predicate;
import java.util.stream.IntStream;

/**
 * Calculates the widths for the columns of the keystore table. Works on plain numbers only, measuring the content
 * and applying the widths to the table is done by {@link TableColumnAdjuster}.
 * <ul>
 * <li>If there is more space than required, every column is as wide as its content plus padding and columns with free
 * text (or all columns if there are none) share the rest.</li>
 * <li>If there is not enough space for the padding, the padding is reduced.</li>
 * <li>If there is not enough space for the content, columns keep a small padding so that their texts do not touch
 * and columns with free text are shortened first. Only when they are down to a minimum, all columns are
 * shortened.</li>
 * </ul>
 */
final class ColumnWidthCalculator {

    private static final double FF = 0.7; // fudge factor for font size to column size

    // minimum width of a column, taken from TableColumn.java
    private static final int MIN_WIDTH = 15;

    /**
     * A column of the table.
     *
     * @param contentWidth Width that is required to show header and cells completely; for a column that is not
     *                     resizable its fixed width
     * @param resizable    False if the column has a fixed width
     * @param freeText     True if the column contains text of arbitrary length that may be shortened
     */
    record Column(int contentWidth, boolean resizable, boolean freeText) {
    }

    private ColumnWidthCalculator() {
    }

    /**
     * Get the unit that paddings and minimum widths are based on: the estimated width of one character.
     *
     * @param fontSize Font size of the table
     * @return Width of one character
     */
    static int unit(int fontSize) {
        return (int) (fontSize * FF);
    }

    /**
     * Calculate the widths of all columns.
     *
     * @param columns          The columns of the table
     * @param availableWidth   Width of the table
     * @param padding          Additional width for every resizable column if there is enough space
     * @param minPadding       Additional width that resizable columns keep if content has to be truncated
     * @param minFreeTextWidth Width down to which columns with free text are shortened before other columns are
     * @return Width for every column; the sum is the available width unless that is too small for the minimum widths
     */
    static int[] calculate(List<Column> columns, int availableWidth, int padding, int minPadding,
                           int minFreeTextWidth) {
        int[] widths = columns.stream().mapToInt(Column::contentWidth).toArray();
        int[] resizable = indices(columns, Column::resizable);
        if (resizable.length == 0) {
            return widths;
        }

        int[] freeText = indices(columns, c -> c.resizable() && c.freeText());
        int[] fixedFormat = indices(columns, c -> c.resizable() && !c.freeText());
        int available = availableWidth - IntStream.range(0, widths.length).filter(i -> !columns.get(i).resizable())
                                                  .map(i -> widths[i]).sum();
        int content = sum(widths, resizable);

        if (available >= content + padding * resizable.length) {
            // enough space: remaining space goes to the free text columns
            for (int i : resizable) {
                widths[i] += padding;
            }
            add(widths, freeText.length > 0 ? freeText : resizable, available - sum(widths, resizable), i -> 1);
        } else if (available >= content) {
            // not enough space for the padding
            add(widths, resizable, available - content, i -> 1);
        } else {
            // not enough space for the content
            for (int i : resizable) {
                widths[i] += minPadding;
            }
            int[] paddedWidths = widths.clone();
            for (int i : freeText) {
                widths[i] = Math.min(widths[i], minFreeTextWidth);
            }
            int remaining = available - sum(widths, resizable);
            if (remaining >= 0) {
                add(widths, freeText, remaining, i -> paddedWidths[i] - widths[i]);
            } else {
                shorten(widths, resizable, available);
            }
        }
        return widths;
    }

    /**
     * Shorten columns in proportion to their widths so that they fit into the available width, but not below the
     * minimum width.
     */
    private static void shorten(int[] widths, int[] columns, int available) {
        int[] original = widths.clone();
        int[] scaled = columns;
        boolean changed = true;
        while (changed) {
            changed = false;
            int total = Math.max(1, sum(original, scaled));
            int remaining = available - MIN_WIDTH * (columns.length - scaled.length);
            for (int i : scaled) {
                widths[i] = (int) ((long) original[i] * remaining / total);
            }
            // columns that would get too narrow get the minimum width, the others share what is left
            int[] wideEnough = IntStream.of(scaled).filter(i -> widths[i] >= MIN_WIDTH).toArray();
            if (wideEnough.length < scaled.length) {
                IntStream.of(scaled).filter(i -> widths[i] < MIN_WIDTH).forEach(i -> widths[i] = MIN_WIDTH);
                scaled = wideEnough;
                changed = true;
            }
        }
        add(widths, scaled, available - sum(widths, columns), i -> 1);
    }

    /**
     * Add an amount of pixels to columns in proportion to their weights.
     */
    private static void add(int[] widths, int[] columns, int amount, IntUnaryOperator weight) {
        long totalWeight = IntStream.of(columns).map(weight).sum();
        if (amount <= 0 || totalWeight == 0) {
            return;
        }
        int rest = amount;
        for (int i : columns) {
            int share = (int) ((long) amount * weight.applyAsInt(i) / totalWeight);
            widths[i] += share;
            rest -= share;
        }
        // pixels that are left due to rounding
        for (int i = 0; rest > 0; i = (i + 1) % columns.length) {
            if (weight.applyAsInt(columns[i]) > 0) {
                widths[columns[i]]++;
                rest--;
            }
        }
    }

    private static int[] indices(List<Column> columns, Predicate<Column> filter) {
        return IntStream.range(0, columns.size()).filter(i -> filter.test(columns.get(i))).toArray();
    }

    private static int sum(int[] widths, int[] columns) {
        return IntStream.of(columns).map(i -> widths[i]).sum();
    }
}
