package com.digibank.app;

import com.digibank.adapter.CityControllerAdapter;
import com.digibank.adapter.CityControllerPort;
import com.digibank.adapter.LegacyOtInterface;
import com.digibank.command.CommandRequest;
import com.digibank.command.TransferCommand;
import com.digibank.command.UnlockEvChargerCommand;
import com.digibank.core.BankService;
import com.digibank.core.Capability;
import com.digibank.core.Currency;
import com.digibank.core.Role;
import com.digibank.monitor.MetricsRegistry;
import com.digibank.observer.IntrusionAlertObserver;
import com.digibank.observer.MetricsObserver;
import com.digibank.observer.SecurityEvent;
import com.digibank.observer.SecurityEventBus;
import com.digibank.security.AccessDeniedException;
import com.digibank.security.CapabilityToken;
import com.digibank.security.SecurityGateway;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.math.BigDecimal;
import java.time.format.DateTimeFormatter;
import java.util.Map;

/**
 * Deliverable D2 — DigiBank secure GUI with <b>live security &amp; performance monitoring</b>.
 *
 * <p>A Swing desktop dashboard wired directly to the running security core. The top half runs
 * real banking/city operations (and lets you launch each attack); the bottom half shows
 * live-updating metrics (latency, throughput, availability) and a real-time intrusion-alert
 * feed driven by the {@link SecurityEventBus} Observer pattern. Everything shown is produced
 * by the actual backend — no mock numbers.</p>
 */
@SuppressWarnings("serial") // Swing window, never serialized
public final class DigiBankDashboard extends JFrame {

    // palette
    private static final Color BG = new Color(0x0F1420);
    private static final Color CARD = new Color(0x1B2435);
    private static final Color ACCENT = new Color(0x2DD4BF);
    private static final Color DANGER = new Color(0xF87171);
    private static final Color TEXT = new Color(0xE5E9F0);
    private static final Color MUTE = new Color(0x8C98AD);
    private static final Font H1 = new Font("SansSerif", Font.BOLD, 20);
    private static final Font MONO = new Font("Monospaced", Font.PLAIN, 12);
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final SecurityGateway gw;
    private final BankService bank = new BankService();
    private final CityControllerPort city = new CityControllerAdapter(new LegacyOtInterface());
    private final MetricsRegistry metrics = new MetricsRegistry();
    private final TransferCommand transfer;
    private final UnlockEvChargerCommand unlock;
    private CapabilityToken resident, operator;

    // live widgets
    private final JLabel vOps = metricValue("0");
    private final JLabel vThroughput = metricValue("0.0");
    private final JLabel vLatency = metricValue("0.00");
    private final JLabel vAvail = metricValue("100%");
    private final JLabel vAlerts = metricValue("0");
    private final JLabel vBalAlice = kv("ALICE01: 1000.00");
    private final JLabel vBalBob = kv("BOB02: 500.00");
    private final JTextArea alertFeed = new JTextArea();
    private final JTextArea auditView = new JTextArea();
    private final DefaultTableModel latencyModel =
            new DefaultTableModel(new Object[]{"Action", "Count", "Avg ms", "Max ms"}, 0);
    private JTabbedPane tabs;

    public DigiBankDashboard() {
        super("DigiBank — Secure Operations & Live Monitoring");
        this.gw = SecurityGateway.getInstance();
        this.transfer = new TransferCommand(bank);
        this.unlock = new UnlockEvChargerCommand(city);
        bootstrapBackend();
        buildUi();
        startRefreshTimer();
    }

    private void bootstrapBackend() {
        SecurityEventBus bus = SecurityEventBus.getInstance();
        bus.clear();
        bus.subscribe(new IntrusionAlertObserver(metrics));
        bus.subscribe(new MetricsObserver(metrics));
        // Live feed observer -> append to GUI on the EDT
        bus.subscribe(e -> SwingUtilities.invokeLater(() -> {
            if (e.isIntrusion()) {
                alertFeed.append("[" + TS.format(java.time.LocalTime.now()) + "] "
                        + e.type() + "  " + e.subject() + " / " + e.action() + "  :: " + e.detail() + "\n");
                alertFeed.setCaretPosition(alertFeed.getDocument().getLength());
            }
        }));

        gw.register("resident_ali", "S3cure!pass".toCharArray(), Role.RESIDENT);
        gw.register("ot_operator", "Grid#Op2026".toCharArray(), Role.OT_OPERATOR);
        bank.openAccount("ALICE01", "resident_ali", Currency.TRY, new BigDecimal("1000.00"));
        bank.openAccount("BOB02", "resident_bob", Currency.TRY, new BigDecimal("500.00"));
        resident = gw.login("resident_ali", "S3cure!pass".toCharArray());
        operator = gw.login("ot_operator", "Grid#Op2026".toCharArray());
    }

    // ------------------------------------------------------------------ UI
    private void buildUi() {
        getContentPane().setBackground(BG);
        setLayout(new BorderLayout(12, 12));
        ((JComponent) getContentPane()).setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

        JLabel title = new JLabel("🔒  DigiBank  —  Secure Smart-City Banking Dashboard");
        title.setFont(H1);
        title.setForeground(TEXT);
        JLabel sub = new JLabel("CENG 416 Term Project · live security & performance monitoring");
        sub.setForeground(MUTE);
        JPanel header = new JPanel(new BorderLayout());
        header.setOpaque(false);
        header.add(title, BorderLayout.NORTH);
        header.add(sub, BorderLayout.SOUTH);
        add(header, BorderLayout.NORTH);

        add(buildControls(), BorderLayout.WEST);
        add(buildCenter(), BorderLayout.CENTER);

        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setSize(1060, 660);
        setLocationRelativeTo(null);
    }

    private JPanel buildControls() {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBackground(CARD);
        p.setBorder(BorderFactory.createEmptyBorder(14, 14, 14, 14));
        p.setPreferredSize(new Dimension(250, 0));

        p.add(sectionLabel("OPERATIONS"));
        p.add(button("Legitimate Transfer (100)", ACCENT, e -> doLegitTransfer()));
        p.add(button("Emergency Override (priority)", ACCENT, e -> doEmergencyOverride()));
        p.add(Box.createVerticalStrut(14));
        p.add(sectionLabel("ATTACK SIMULATIONS"));
        p.add(button("Replay Attack", DANGER, e -> doReplay()));
        p.add(button("Privilege Escalation", DANGER, e -> doPrivEsc()));
        p.add(button("Injection Attempt", DANGER, e -> doInjection()));
        p.add(button("DoS Flood (120 reqs)", DANGER, e -> doDosFlood()));
        p.add(Box.createVerticalStrut(14));
        p.add(sectionLabel("BALANCES"));
        vBalAlice.setAlignmentX(LEFT_ALIGNMENT);
        vBalBob.setAlignmentX(LEFT_ALIGNMENT);
        p.add(vBalAlice);
        p.add(vBalBob);
        p.add(Box.createVerticalGlue());
        return p;
    }

    private JComponent buildCenter() {
        JPanel center = new JPanel(new BorderLayout(10, 10));
        center.setOpaque(false);

        // metric cards row
        JPanel cards = new JPanel(new GridLayout(1, 5, 10, 0));
        cards.setOpaque(false);
        cards.add(card("TOTAL OPS", vOps));
        cards.add(card("THROUGHPUT /s", vThroughput));
        cards.add(card("AVG LATENCY ms", vLatency));
        cards.add(card("AVAILABILITY", vAvail));
        cards.add(card("INTRUSION ALERTS", vAlerts));
        center.add(cards, BorderLayout.NORTH);

        tabs = new JTabbedPane();
        tabs.setBackground(CARD);
        tabs.setForeground(Color.BLACK);

        // latency table
        JTable table = new JTable(latencyModel);
        table.setEnabled(false);
        tabs.addTab("Performance", new JScrollPane(table));

        // alerts
        alertFeed.setEditable(false);
        alertFeed.setBackground(new Color(0x14181F));
        alertFeed.setForeground(DANGER);
        alertFeed.setFont(MONO);
        tabs.addTab("Security Alerts", new JScrollPane(alertFeed));

        // audit
        auditView.setEditable(false);
        auditView.setBackground(new Color(0x14181F));
        auditView.setForeground(new Color(0x9AE6B4));
        auditView.setFont(MONO);
        tabs.addTab("Audit Trail (hash-chained)", new JScrollPane(auditView));

        center.add(tabs, BorderLayout.CENTER);
        return center;
    }

    // ------------------------------------------------------------------ actions
    private void doLegitTransfer() {
        try {
            transfer.handle(ClientSdk.signedTransfer(gw, resident, "ALICE01", "BOB02", "100.00"));
        } catch (RuntimeException ex) { /* shown via alerts */ }
    }

    private void doEmergencyOverride() {
        // Authorized OT operator actuates city hardware (priority/critical lane).
        try {
            unlock.handle(ClientSdk.signedUnlock(gw, operator, "CHARGER07"));
        } catch (RuntimeException ignored) {}
    }

    private void doReplay() {
        CommandRequest req = ClientSdk.signedTransfer(gw, resident, "ALICE01", "BOB02", "25.00");
        try { transfer.handle(req); } catch (RuntimeException ignored) {}
        try { transfer.handle(req); } catch (RuntimeException ignored) {} // replay -> blocked
    }

    private void doPrivEsc() {
        try { unlock.handle(ClientSdk.signedUnlock(gw, resident, "CHARGER01")); }
        catch (AccessDeniedException ignored) {}
    }

    private void doInjection() {
        try { transfer.handle(ClientSdk.signedTransfer(gw, resident, "ALICE01", "BOB02;DROP", "10.00")); }
        catch (RuntimeException ignored) {}
    }

    private void doDosFlood() {
        new Thread(() -> {
            for (int i = 0; i < 120; i++) {
                try { transfer.handle(ClientSdk.signedTransfer(gw, resident, "ALICE01", "BOB02", "1.00")); }
                catch (RuntimeException ignored) {} // excess blocked by rate limiter
            }
        }).start();
    }

    // ------------------------------------------------------------------ refresh
    private void startRefreshTimer() {
        new Timer(500, e -> refresh()).start();
    }

    private void refresh() {
        vOps.setText(String.valueOf(metrics.totalRequests()));
        vThroughput.setText(String.format("%.1f", metrics.throughputPerSec()));
        double avg = metrics.perAction().values().stream()
                .mapToDouble(MetricsRegistry.Stat::avgMillis).average().orElse(0);
        vLatency.setText(String.format("%.2f", avg));
        double availPct = metrics.availabilityPct();
        vAvail.setText(String.format("%.1f%%", availPct));
        vAvail.setForeground(availPct >= 99.5 ? ACCENT : DANGER);
        vAlerts.setText(String.valueOf(metrics.intrusionAlerts()));
        vBalAlice.setText("ALICE01: " + bank.get("ALICE01").balance());
        vBalBob.setText("BOB02: " + bank.get("BOB02").balance());

        latencyModel.setRowCount(0);
        for (Map.Entry<String, MetricsRegistry.Stat> en : metrics.perAction().entrySet()) {
            MetricsRegistry.Stat s = en.getValue();
            latencyModel.addRow(new Object[]{en.getKey(), s.count(),
                    String.format("%.3f", s.avgMillis()), String.format("%.3f", s.maxMillis())});
        }

        StringBuilder sb = new StringBuilder();
        var entries = gw.auditLog().entries();
        int from = Math.max(0, entries.size() - 40);
        for (int i = from; i < entries.size(); i++) {
            var en = entries.get(i);
            sb.append(String.format("#%-3d %-14s %-18s %-22s %s%n",
                    en.index(), en.subject(), en.action(), en.outcome(),
                    en.hash().substring(0, 10) + "…"));
        }
        sb.append("\nchain integrity: ").append(gw.auditLog().verifyIntegrity() ? "VERIFIED ✓" : "BROKEN ✗");
        auditView.setText(sb.toString());
    }

    // ------------------------------------------------------------------ widget helpers
    private static JLabel metricValue(String s) {
        JLabel l = new JLabel(s);
        l.setFont(new Font("SansSerif", Font.BOLD, 26));
        l.setForeground(ACCENT);
        return l;
    }

    private JPanel card(String label, JLabel value) {
        JPanel c = new JPanel(new BorderLayout());
        c.setBackground(CARD);
        c.setBorder(BorderFactory.createEmptyBorder(12, 14, 12, 14));
        JLabel t = new JLabel(label);
        t.setForeground(MUTE);
        t.setFont(new Font("SansSerif", Font.PLAIN, 11));
        c.add(t, BorderLayout.NORTH);
        c.add(value, BorderLayout.CENTER);
        return c;
    }

    private JLabel sectionLabel(String s) {
        JLabel l = new JLabel(s);
        l.setForeground(MUTE);
        l.setFont(new Font("SansSerif", Font.BOLD, 11));
        l.setAlignmentX(LEFT_ALIGNMENT);
        l.setBorder(BorderFactory.createEmptyBorder(4, 0, 6, 0));
        return l;
    }

    private JLabel kv(String s) {
        JLabel l = new JLabel(s);
        l.setForeground(TEXT);
        l.setFont(MONO);
        return l;
    }

    private JButton button(String text, Color color, java.awt.event.ActionListener a) {
        JButton b = new JButton(text);
        b.setAlignmentX(LEFT_ALIGNMENT);
        b.setMaximumSize(new Dimension(230, 34));
        b.setBackground(color);
        b.setForeground(new Color(0x0F1420));
        b.setFocusPainted(false);
        b.setFont(new Font("SansSerif", Font.BOLD, 12));
        b.addActionListener(a);
        return b;
    }

    /** Runs a scripted sequence so the live widgets populate (used for screenshots/review). */
    public void runAutoScenario() {
        new Thread(() -> {
            try {
                for (int i = 0; i < 6; i++) { doLegitTransfer(); Thread.sleep(120); }
                doReplay();        Thread.sleep(200);
                doPrivEsc();       Thread.sleep(200);
                doInjection();     Thread.sleep(200);
                doEmergencyOverride(); Thread.sleep(200);
                doDosFlood();
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }, "auto-scenario").start();
    }

    public void selectTab(int i) {
        if (tabs != null && i >= 0 && i < tabs.getTabCount()) tabs.setSelectedIndex(i);
    }

    public static void main(String[] args) {
        SecurityGateway.resetForDemo();
        boolean auto = args.length > 0 && args[0].equals("auto");
        int tab = args.length > 1 ? Integer.parseInt(args[1]) : 0;
        SwingUtilities.invokeLater(() -> {
            DigiBankDashboard d = new DigiBankDashboard();
            d.setVisible(true);
            if (auto) {
                d.runAutoScenario();
                new Timer(4000, e -> { d.selectTab(tab); ((Timer) e.getSource()).stop(); }).start();
            }
        });
    }
}
