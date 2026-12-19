package firewall.storage;

import firewall.analysis.RuleIdentity;
import firewall.model.ParseResult;
import firewall.parser.RuleParser;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Pattern;

public final class SnapshotStore {

    // The first character must be a letter or digit.
    // Remaining characters may also include underscores or hyphens.
    // Allows up to 63 additional characters.
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_-]{0,63}");

    private static final String EXTENSION = ".rules";

    private final Path root;

    public record SnapshotInfo(
            String systemId,
            String name,
            Instant savedAt) {}

    public record Snapshot(
            String systemId,
            String name,
            Instant savedAt,
            String rawExport,
            ParseResult parsed) {

        //* Example: Two identical rules produce
        // two indexed entries.
        public List<RuleIdentity.Entry> entries() {
            return RuleIdentity.index(parsed.rules());
        }
    }

    //* Example: new SnapshotStore(Path.of("snapshots"))
    // creates the storage directory.
    public SnapshotStore(Path root) throws IOException {

        this.root = root.toAbsolutePath().normalize();

        Files.createDirectories(this.root);

        if (!Files.isDirectory(
                this.root, LinkOption.NOFOLLOW_LINKS)) {

            throw new IOException(
                    "Invalid snapshot directory: " + this.root
            );
        }
    }

    //* Example: save("web-server", "saturday",
    // Path.of("rules.txt")).
    public Snapshot save(
            String systemId,
            String name,
            Path source) throws IOException {

        validateName(name);

        Path directory = systemDirectory(systemId);

        String raw = Files.readString(
                source, StandardCharsets.UTF_8
        );

        Files.createDirectories(directory);

        Path destination =
                directory.resolve(name + EXTENSION);

        if (Files.exists(
                destination, LinkOption.NOFOLLOW_LINKS)) {

            throw new FileAlreadyExistsException(
                    destination.toString()
            );
        }

        Path temp = Files.createTempFile(
                directory, ".saving-", ".tmp"
        );

        try {
            Files.writeString(
                    temp, raw, StandardCharsets.UTF_8
            );

            Files.move(temp, destination);

        } finally {
            Files.deleteIfExists(temp);
        }

        return load(systemId, name);
    }

    //* Example: load("web-server", "saturday")
    // returns the saved configuration.
    public Snapshot load(
            String systemId,
            String name) throws IOException {

        validateName(name);

        Path path = systemDirectory(systemId)
                .resolve(name + EXTENSION);

        BasicFileAttributes attrs = Files.readAttributes(
                path,
                BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS
        );

        if (!attrs.isRegularFile()) {
            throw new IOException(
                    "Not a regular snapshot file: " + path
            );
        }

        String raw = Files.readString(
                path, StandardCharsets.UTF_8
        );

        ParseResult parsed =
                RuleParser.parseLines(raw.lines().toList());

        return new Snapshot(
                systemId,
                name,
                attrs.lastModifiedTime().toInstant(),
                raw,
                parsed
        );
    }

    //* Example: list("web-server") returns
    // its saved versions, oldest first.
    public List<SnapshotInfo> list(
            String systemId) throws IOException {

        Path directory = systemDirectory(systemId);

        if (!Files.exists(
                directory, LinkOption.NOFOLLOW_LINKS)) {

            return List.of();
        }

        List<SnapshotInfo> result = new ArrayList<>();

        try (var files = Files.list(directory)) {

            for (Path file : files.toList()) {

                String filename =
                        file.getFileName().toString();

                if (!filename.endsWith(EXTENSION)
                        || !Files.isRegularFile(
                        file, LinkOption.NOFOLLOW_LINKS)) {

                    continue;
                }

                String name = filename.substring(
                        0,
                        filename.length() - EXTENSION.length()
                );

                if (!NAME.matcher(name).matches()) {
                    continue;
                }

                Instant savedAt = Files.getLastModifiedTime(
                        file, LinkOption.NOFOLLOW_LINKS
                ).toInstant();

                result.add(
                        new SnapshotInfo(systemId, name, savedAt)
                );
            }
        }

        result.sort(
                Comparator.comparing(SnapshotInfo::savedAt)
                        .thenComparing(SnapshotInfo::name)
        );

        return List.copyOf(result);
    }

    //* Example: listSystems() returns
    // ["database-server", "web-server"].
    public List<String> listSystems() throws IOException {

        try (var paths = Files.list(root)) {

            return paths
                    .filter(p -> Files.isDirectory(
                            p, LinkOption.NOFOLLOW_LINKS
                    ))
                    .map(p -> p.getFileName().toString())
                    .filter(name -> NAME.matcher(name).matches())
                    .sorted()
                    .toList();
        }
    }

    //* Example: systemDirectory("web-server")
    // gives snapshots/web-server.
    private Path systemDirectory(
            String systemId) throws IOException {

        validateName(systemId);

        Path directory = root.resolve(systemId);

        if (Files.exists(
                directory, LinkOption.NOFOLLOW_LINKS)

                && !Files.isDirectory(
                directory, LinkOption.NOFOLLOW_LINKS)) {

            throw new IOException(
                    "Invalid system directory: " + directory
            );
        }

        return directory;
    }

    //* Example: "web-server" is valid,
    // "../outside" is rejected.
    private static void validateName(String value) {

        if (value == null || !NAME.matcher(value).matches()) {

            throw new IllegalArgumentException(
                    "Use 1-64 letters, digits, underscores or "
                            + "hyphens; start with a letter or digit."
            );
        }
    }
}