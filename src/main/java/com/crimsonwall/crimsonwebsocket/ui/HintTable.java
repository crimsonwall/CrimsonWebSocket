/*
 * CrimsonWebSocket - protocol-agnostic WebSocket frame capture and mutation for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonwebsocket.ui;

import java.awt.Color;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JTable;
import javax.swing.table.TableModel;

/** A table that paints a short guidance message when it has no rows. */
@SuppressWarnings("serial")
public class HintTable extends JTable {

    private String emptyText = "";

    public HintTable(TableModel model) {
        super(model);
    }

    /** Sets the text shown while the table is empty. Lines are wrapped at about 70 chars. */
    public void setEmptyText(String text) {
        this.emptyText = text == null ? "" : text;
        repaint();
    }

    @Override
    protected void paintComponent(Graphics g) {
        super.paintComponent(g);
        if (getRowCount() > 0 || emptyText.isBlank()) {
            return;
        }
        Graphics2D g2 = (Graphics2D) g.create();
        try {
            g2.setRenderingHint(
                    RenderingHints.KEY_TEXT_ANTIALIASING,
                    RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            Color foreground = getForeground();
            if (foreground == null) {
                foreground = Color.GRAY;
            }
            g2.setColor(new Color(foreground.getRed(), foreground.getGreen(), foreground.getBlue(), 150));
            g2.setFont(getFont());
            FontMetrics metrics = g2.getFontMetrics();
            List<String> lines = wrap(emptyText, metrics, Math.max(120, getWidth() - 40));
            int totalHeight = lines.size() * (metrics.getHeight() + 2);
            int y = Math.max(24, Math.min(getHeight() / 2 - totalHeight / 2 + metrics.getAscent(), getHeight() - 12));
            for (String line : lines) {
                int x = Math.max(12, (getWidth() - metrics.stringWidth(line)) / 2);
                g2.drawString(line, x, y);
                y += metrics.getHeight() + 2;
            }
        } finally {
            g2.dispose();
        }
    }

    private static List<String> wrap(String text, FontMetrics metrics, int maxWidth) {
        List<String> lines = new ArrayList<>();
        for (String paragraph : text.split("\\n")) {
            String[] words = paragraph.split(" ");
            StringBuilder line = new StringBuilder();
            for (String word : words) {
                String candidate = line.length() == 0 ? word : line + " " + word;
                if (metrics.stringWidth(candidate) > maxWidth && line.length() > 0) {
                    lines.add(line.toString());
                    line = new StringBuilder(word);
                } else {
                    line = new StringBuilder(candidate);
                }
            }
            if (line.length() > 0) {
                lines.add(line.toString());
            }
        }
        if (lines.isEmpty()) {
            lines.add("");
        }
        return lines;
    }
}
