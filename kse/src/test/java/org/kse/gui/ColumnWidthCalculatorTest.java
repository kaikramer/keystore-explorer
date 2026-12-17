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

import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.kse.gui.ColumnWidthCalculator.Column;

/**
 * Unit tests for ColumnWidthCalculator.
 */
class ColumnWidthCalculatorTest {
    private static final int PADDING = 20;
    private static final int MIN_PADDING = 5;
    private static final int MIN_FREE_TEXT = 100;

    private static final Column ICON = new Column(28, false, false);

    // icon, name (free text), algorithm, date, subject (free text): content 28 + 520, with padding 28 + 600
    private static final List<Column> COLUMNS = List.of(ICON, text(200), fixed(60), fixed(160), text(100));

    @ParameterizedTest
    @CsvSource({ "12, 8", "13, 9", "14, 9", "15, 10" })
    void unitIsDerivedFromFontSize(int fontSize, int expectedUnit) {
        assertThat(ColumnWidthCalculator.unit(fontSize)).isEqualTo(expectedUnit);
    }

    @Test
    void exactFitGivesContentPlusPadding() {
        assertThat(calculate(COLUMNS, 628)).containsExactly(28, 220, 80, 180, 120);
    }

    @Test
    void surplusGoesToFreeTextColumns() {
        assertThat(calculate(COLUMNS, 1028)).containsExactly(28, 420, 80, 180, 320);
    }

    @Test
    void surplusGoesToAllColumnsIfThereIsNoFreeText() {
        assertThat(calculate(List.of(ICON, fixed(60), fixed(160)), 588)).containsExactly(28, 230, 330);
    }

    @Test
    void paddingIsReducedBeforeContentIsTruncated() {
        assertThat(calculate(COLUMNS, 588)).containsExactly(28, 210, 70, 170, 110);
        assertThat(calculate(COLUMNS, 548)).containsExactly(28, 200, 60, 160, 100);
    }

    @Test
    void freeTextIsShortenedBeforeOtherColumns() {
        // other columns keep their content and the minimum padding
        assertThat(calculate(COLUMNS, 498)).containsExactly(28, 139, 65, 165, 101);
        assertThat(calculate(COLUMNS, 458)).containsExactly(28, 100, 65, 165, 100);
    }

    @Test
    void freeTextColumnsAreShortenedInProportionToWhatTheyCanGiveUp() {
        List<Column> columns = List.of(text(400), text(200), fixed(60));

        // with minimum padding 305 and 105 px above the minimum, 195 px are left for that
        assertThat(calculate(columns, 460)).containsExactly(246, 149, 65);
    }

    @Test
    void allColumnsAreShortenedIfFreeTextIsAtItsMinimum() {
        // free text at minimum and minimum padding: 28 + 430, half of that is available
        assertThat(calculate(COLUMNS, 243)).containsExactly(28, 51, 32, 82, 50);
    }

    @Test
    void columnsAreNotShortenedBelowTheMinimumWidth() {
        assertThat(calculate(COLUMNS, 40)).containsExactly(28, 15, 15, 15, 15);
        assertThat(calculate(COLUMNS, 0)).containsExactly(28, 15, 15, 15, 15);
    }

    @Test
    void fixedColumnsKeepTheirWidth() {
        List<Column> icons = List.of(ICON, ICON, ICON);

        assertThat(calculate(icons, 500)).containsExactly(28, 28, 28);
        assertThat(calculate(icons, 10)).containsExactly(28, 28, 28);
    }

    @Test
    void emptyTableHasNoWidths() {
        assertThat(calculate(List.of(), 500)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(ints = { 88, 89, 100, 237, 238, 239, 447, 448, 449, 497, 547, 548, 549, 627, 628, 629, 1001, 2500 })
    void widthsAlwaysAddUpToTheAvailableWidth(int availableWidth) {
        assertThat(Arrays.stream(calculate(COLUMNS, availableWidth)).sum()).isEqualTo(availableWidth);
    }

    private static int[] calculate(List<Column> columns, int availableWidth) {
        return ColumnWidthCalculator.calculate(columns, availableWidth, PADDING, MIN_PADDING, MIN_FREE_TEXT);
    }

    private static Column text(int contentWidth) {
        return new Column(contentWidth, true, true);
    }

    private static Column fixed(int contentWidth) {
        return new Column(contentWidth, true, false);
    }
}
