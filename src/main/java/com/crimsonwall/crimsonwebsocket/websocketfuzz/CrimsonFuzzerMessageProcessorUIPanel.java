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
package com.crimsonwall.crimsonwebsocket.websocketfuzz;

import com.crimsonwall.crimsonwebsocket.mutation.MutationMode;
import java.awt.GridLayout;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;

/** Editor panel for the Crimson mutation processor in ZAP's WebSocket Fuzzer dialog. */
public final class CrimsonFuzzerMessageProcessorUIPanel {

    private final JPanel panel = new JPanel(new GridLayout(2, 2, 4, 4));
    private final JComboBox<MutationMode> modeBox = new JComboBox<>(MutationMode.values());
    private final JTextField pathField = new JTextField("");

    public CrimsonFuzzerMessageProcessorUIPanel() {
        panel.add(new JLabel("Structural mutation:"));
        modeBox.setToolTipText(
                "Structural mutation applied to the fuzzed JSON/protocol WebSocket message");
        panel.add(modeBox);
        panel.add(new JLabel("Field path (optional):"));
        pathField.setToolTipText(
                "JSON path such as user.name; leave blank to use the first non-control scalar field");
        panel.add(pathField);
        modeBox.setSelectedItem(MutationMode.TYPE_CONFUSION);
    }

    public JPanel getComponent() {
        return panel;
    }

    public void setFuzzerMessageProcessorUI(CrimsonFuzzerMessageProcessorUI processorUI) {
        if (processorUI == null || processorUI.getFuzzerMessageProcessor() == null) {
            return;
        }
        CrimsonFuzzerMessageProcessor processor = processorUI.getFuzzerMessageProcessor();
        modeBox.setSelectedItem(processor.getMode());
        pathField.setText(processor.getPath());
    }

    public CrimsonFuzzerMessageProcessorUI getFuzzerMessageProcessorUI() {
        MutationMode mode =
                modeBox.getSelectedItem() instanceof MutationMode selected
                        ? selected
                        : MutationMode.TYPE_CONFUSION;
        return new CrimsonFuzzerMessageProcessorUI(
                new CrimsonFuzzerMessageProcessor(mode, pathField.getText()));
    }

    public boolean validate() {
        return modeBox.getSelectedItem() != null;
    }

    public void clear() {
        modeBox.setSelectedItem(MutationMode.TYPE_CONFUSION);
        pathField.setText("");
    }

    public String getHelpTarget() {
        return "";
    }
}
