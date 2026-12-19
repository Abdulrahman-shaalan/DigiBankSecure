package com.digibank.observer;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.format.DateTimeFormatter;

/**
 * BONUS (Observer): exports every operation to a timestamped {@code .txt} file in real time.
 *
 * <p>The brief's bonus task asks DigiBank to "export txt file with today's time stamp" and to
 * monitor that {@code ./txt} path. This observer owns that file: on each security event it
 * appends a timestamped line, so the exported transcript grows live as the app runs. The
 * {@link EmailNotifierObserver} watches the same file to e-mail it in real time.</p>
 */
public final class FileExportObserver implements SecurityObserver {

    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS");
    private final Path txtPath;

    public FileExportObserver(Path txtPath) {
        this.txtPath = txtPath;
        try {
            if (txtPath.getParent() != null) Files.createDirectories(txtPath.getParent());
            String stamp = java.time.LocalDateTime.now().format(TS);
            Files.writeString(txtPath,
                    "DigiBank export file - created " + stamp + System.lineSeparator()
                    + "=================================================" + System.lineSeparator(),
                    StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot initialise export file", e);
        }
    }

    @Override
    public void onEvent(SecurityEvent e) {
        String stamp = java.time.LocalDateTime.ofInstant(e.at(), java.time.ZoneId.systemDefault()).format(TS);
        String line = stamp + " | " + e.type() + " | subject=" + e.subject()
                + " | action=" + e.action() + " | " + e.detail() + System.lineSeparator();
        try {
            Files.writeString(txtPath, line, StandardCharsets.UTF_8, StandardOpenOption.APPEND);
        } catch (IOException ex) {
            System.err.println("[export error] " + ex.getMessage());
        }
    }

    public Path txtPath() { return txtPath; }
}
