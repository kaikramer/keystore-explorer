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

import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import javax.imageio.ImageIO;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.kse.crypto.digest.DigestType;
import org.kse.gui.KeyStoreTableFixture.Content;
import org.kse.gui.KeyStoreTableHarness.Column;
import org.kse.gui.KeyStoreTableHarness.Result;
import org.kse.gui.KeyStoreTableHarness.Tab;

/**
 * Tests the column widths of the keystore table for combinations of table content, window width, enabled columns and
 * whether the keystore is the first one that is opened.
 * <p>
 * Text widths depend on operating system, JDK and fonts. The tests therefore check rules instead of pixel values.
 * </p>
 * <p>
 * {@link #qualityRules} is tagged with {@value #QUALITY_TAG}. The Gradle task <code>columnWidthTest</code> runs only
 * this test and writes a report for every scenario, which helps when working on the algorithm.
 * </p>
 * <p>
 * The tests work without a window. {@link TableColumnAdjusterWindowTest} checks that the application behaves the
 * same.
 * </p>
 */
class TableColumnAdjusterTest {
    static final String QUALITY_TAG = "columnQuality";

    private static final String REPORT_DIR_PROPERTY = "kse.columnWidthReportDir";

    private static final int ICON_COLUMNS = 3;
    private static final int ICON_COLUMN_WIDTH = 28;

    // values taken from TableColumn: a column with these limits can be resized freely by the user
    private static final int DEFAULT_MIN_WIDTH = 15;
    private static final int DEFAULT_MAX_WIDTH = Integer.MAX_VALUE;

    /** Unused width that is accepted as padding of a column. */
    private static final int PADDING = 24;

    /** Unused width that is accepted for a column with a fixed format if a free text column could take it instead. */
    private static final int MAX_FIXED_FORMAT_UNUSED = 2 * PADDING;

    /** A free text column that is wider than this can still give up width for other columns. */
    private static final int MIN_FREE_TEXT_WIDTH = 120;

    private static final int[] WIDTHS = { 500, 900, 1600, 2500 };

    private static final List<String> summary = new ArrayList<>();

    /**
     * Settings for the enabled columns.
     */
    enum ColumnSet {
        DEFAULT(c -> {
        }),
        NAME_ONLY(c -> {
            disableAll(c);
            c.setEnableEntryName(true);
        }),
        WITHOUT_NAME(c -> c.setEnableEntryName(false)),
        DISTINGUISHED_NAMES(c -> {
            disableAll(c);
            c.setEnableEntryName(true);
            c.setEnableSubjectDN(true);
            c.setEnableIssuerDN(true);
            c.setEnableCertificateExpiry(true);
        }),
        KEY_IDENTIFIERS(c -> {
            disableAll(c);
            c.setEnableEntryName(true);
            c.setEnableAlgorithm(true);
            c.setEnableSKI(true);
            c.setEnableAKI(true);
            c.setEnableFingerprint(true);
        }),
        ALL(c -> {
            c.setEnableCertificateValidityStart(true);
            c.setEnableSKI(true);
            c.setEnableAKI(true);
            c.setEnableIssuerDN(true);
            c.setEnableSubjectDN(true);
            c.setEnableCurve(true);
            c.setEnableIssuerCN(true);
            c.setEnableSubjectCN(true);
            c.setEnableIssuerO(true);
            c.setEnableSubjectO(true);
            c.setEnableSerialNumberHex(true);
            c.setEnableSerialNumberDec(true);
            c.setEnableFingerprint(true);
        });

        private final Consumer<KeyStoreTableColumns> config;

        ColumnSet(Consumer<KeyStoreTableColumns> config) {
            this.config = config;
        }

        KeyStoreTableColumns create() {
            KeyStoreTableColumns columns = new KeyStoreTableColumns();
            columns.setFingerprintAlg(DigestType.SHA256);
            config.accept(columns);
            return columns;
        }

        private static void disableAll(KeyStoreTableColumns c) {
            c.setEnableEntryName(false);
            c.setEnableAlgorithm(false);
            c.setEnableKeySize(false);
            c.setEnableCertificateExpiry(false);
            c.setEnableLastModified(false);
        }
    }

    record Scenario(Content content, ColumnSet columnSet, int width, Tab tab) {
        KeyStoreTableHarness open() throws Exception {
            return KeyStoreTableHarness.open(KeyStoreTableFixture.history(content), columnSet.create(), width, tab);
        }

        @Override
        public String toString() {
            return content + "-" + columnSet + "-" + width + "-" + tab;
        }
    }

    static Stream<Scenario> scenarios() {
        List<Scenario> scenarios = new ArrayList<>();
        for (Content content : Content.values()) {
            for (ColumnSet columnSet : ColumnSet.values()) {
                for (int width : WIDTHS) {
                    for (Tab tab : Tab.values()) {
                        scenarios.add(new Scenario(content, columnSet, width, tab));
                    }
                }
            }
        }
        return scenarios.stream();
    }

    @BeforeAll
    static void installLnf() throws Exception {
        KeyStoreTableHarness.installLnf();
    }

    @AfterAll
    static void restoreLnfAndWriteSummary() throws Exception {
        KeyStoreTableHarness.restoreLnf();

        Path reportDir = reportDir();
        if (reportDir != null && !summary.isEmpty()) {
            Files.write(reportDir.resolve("summary.txt"), summary);
        }
    }

    @Tag(QUALITY_TAG)
    @ParameterizedTest(name = "{0}")
    @MethodSource("scenarios")
    void qualityRules(Scenario scenario) throws Exception {
        KeyStoreTableHarness harness = scenario.open();
        Result result = harness.measure();
        BufferedImage image = reportDir() == null ? null : harness.paint();

        List<String> violations = violations(result);

        harness.reload();
        List<Integer> reloaded = widths(harness.measure());
        if (!reloaded.equals(widths(result))) {
            violations.add(String.format("RELOAD: widths change when the same keystore is loaded again: %s -> %s",
                                         widths(result), reloaded));
        }

        harness.resize(scenario.width() + 300);
        violations.addAll(resizeViolations("wider", harness.measure()));
        harness.resize(scenario.width() - 200);
        violations.addAll(resizeViolations("narrower", harness.measure()));

        report(scenario, image, result, violations);

        assertThat(violations).as(describe(result)).isEmpty();
    }

    @Test
    void manualAdjustmentIsKeptUntilKeyStoreIsLoadedAgain() throws Exception {
        int nameColumn = ICON_COLUMNS;
        KeyStoreTableHarness harness = new Scenario(Content.MIXED_KEYS, ColumnSet.DEFAULT, 900, Tab.FIRST).open();
        List<Integer> calculated = widths(harness.measure());
        int draggedWidth = calculated.get(nameColumn) - 100;

        harness.dragColumn(nameColumn, draggedWidth);
        List<Integer> dragged = widths(harness.measure());
        assertThat(dragged.get(nameColumn)).isEqualTo(draggedWidth);
        assertThat(dragged.get(nameColumn + 1)).isEqualTo(calculated.get(nameColumn + 1) + 100);

        // the window is resized: no new calculation, the table scales the columns
        harness.resize(1200);
        harness.resize(900);
        assertThat(widths(harness.measure())).isEqualTo(dragged);

        harness.reload();
        assertThat(widths(harness.measure())).isEqualTo(calculated);
    }

    @ParameterizedTest
    @EnumSource(ColumnSet.class)
    void changedColumnsGetSameWidthsAsNewTable(ColumnSet columnSet) throws Exception {
        KeyStoreTableHarness harness = new Scenario(Content.MIXED_KEYS, ColumnSet.DEFAULT, 900, Tab.FIRST).open();
        harness.changeColumns(columnSet.create());
        Result changed = harness.measure();

        Result opened = new Scenario(Content.MIXED_KEYS, columnSet, 900, Tab.FIRST).open().measure();

        assertThat(widths(changed)).isEqualTo(widths(opened));
        assertThat(violations(changed)).isEmpty();

        // the column adjuster of the previous columns must not interfere
        harness.resize(1200);
        assertThat(violations(harness.measure())).isEmpty();
    }

    static List<Integer> widths(Result result) {
        return result.columns().stream().map(Column::width).collect(Collectors.toList());
    }

    private static List<String> resizeViolations(String direction, Result result) {
        List<String> violations = new ArrayList<>();
        for (int i = 0; i < ICON_COLUMNS; i++) {
            int width = result.columns().get(i).width();
            if (width != ICON_COLUMN_WIDTH) {
                violations.add(String.format("RESIZE: icon column %d is %d px wide after making the window %s", i,
                                             width, direction));
            }
        }
        if (result.totalColumnWidth() != expectedTotalWidth(result)) {
            violations.add(String.format(
                    "RESIZE: columns are %d px wide in a table of %d px after making the window %s",
                    result.totalColumnWidth(), result.viewportWidth(), direction));
        }
        return violations;
    }

    /**
     * Columns have to fill the table exactly, unless the table is too narrow even for the minimum column widths.
     */
    private static int expectedTotalWidth(Result result) {
        int minimumWidth = ICON_COLUMNS * ICON_COLUMN_WIDTH + result.resizableColumns().size() * DEFAULT_MIN_WIDTH;
        return Math.max(result.viewportWidth(), minimumWidth);
    }

    private static List<String> violations(Result result) {
        List<String> violations = new ArrayList<>();
        List<Column> columns = result.resizableColumns();
        boolean everythingFits = result.totalNeededWidth() <= result.viewportWidth();
        boolean hasFreeText = columns.stream().anyMatch(Column::freeText);

        for (int i = 0; i < ICON_COLUMNS; i++) {
            int width = result.columns().get(i).width();
            if (width != ICON_COLUMN_WIDTH) {
                violations.add(String.format("ICONS: icon column %d is %d px wide", i, width));
            }
        }
        if (result.totalColumnWidth() != expectedTotalWidth(result)) {
            violations.add(String.format("OVERFLOW: columns are %d px wide in a table of %d px",
                                         result.totalColumnWidth(), result.viewportWidth()));
        }

        for (Column column : columns) {
            if (column.minWidth() != DEFAULT_MIN_WIDTH || column.maxWidth() != DEFAULT_MAX_WIDTH) {
                violations.add(String.format("LIMITS: '%s' cannot be resized freely by the user (min %d, max %d)",
                                             column.name(), column.minWidth(), column.maxWidth()));
            }
            if (column.truncated() > 0) {
                if (everythingFits) {
                    violations.add(String.format("FITS: '%s' is %d px too narrow although all columns would fit",
                                                 column.name(), column.truncated()));
                }
                columns.stream().filter(other -> other != column && other.unused() > PADDING).forEach(
                        other -> violations.add(String.format(
                                "SPARE: '%s' is %d px too narrow while '%s' has %d px of unused width", column.name(),
                                column.truncated(), other.name(), other.unused())));
                if (!column.freeText()) {
                    columns.stream().filter(other -> other.freeText() && other.width() > MIN_FREE_TEXT_WIDTH).forEach(
                            other -> violations.add(String.format(
                                    "SHORTAGE: fixed format column '%s' is %d px too narrow while free text column "
                                    + "'%s' is %d px wide", column.name(), column.truncated(), other.name(),
                                    other.width())));
                }
            }
            if (everythingFits && hasFreeText && !column.freeText() && column.unused() > MAX_FIXED_FORMAT_UNUSED) {
                violations.add(String.format("INFLATED: fixed format column '%s' has %d px of unused width",
                                             column.name(), column.unused()));
            }
        }
        return violations;
    }

    private static String describe(Result result) {
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("viewport width %d, needed width %d%n", result.viewportWidth(),
                                result.totalNeededWidth()));
        sb.append(String.format("%-32s %7s %7s %9s %7s%n", "column", "needed", "width", "truncated", "unused"));
        for (Column column : result.columns()) {
            sb.append(String.format("%-32s %7d %7d %9d %7d%n", column.name(), column.neededWidth(), column.width(),
                                    column.resizable() ? column.truncated() : 0,
                                    column.resizable() ? column.unused() : 0));
        }
        return sb.toString();
    }

    private static void report(Scenario scenario, BufferedImage image, Result result, List<String> violations)
            throws Exception {
        List<Column> columns = result.resizableColumns();
        summary.add(String.format("%-56s truncated %5d px, unused in fixed format columns %5d px, rules: %s", scenario,
                                  columns.stream().mapToInt(Column::truncated).sum(),
                                  columns.stream().filter(c -> !c.freeText()).mapToInt(Column::unused).sum(),
                                  violations.isEmpty() ? "ok" : violations.stream().map(v -> v.split(":")[0])
                                                                          .distinct()
                                                                          .collect(Collectors.joining(", "))));
        Path reportDir = reportDir();
        if (reportDir == null) {
            return;
        }
        Files.writeString(reportDir.resolve(scenario + ".txt"),
                          describe(result) + System.lineSeparator() + String.join(System.lineSeparator(), violations)
                          + System.lineSeparator());
        ImageIO.write(image, "png", reportDir.resolve(scenario + ".png").toFile());
    }

    private static Path reportDir() throws IOException {
        String dir = System.getProperty(REPORT_DIR_PROPERTY);
        return dir == null ? null : Files.createDirectories(Path.of(dir));
    }
}
