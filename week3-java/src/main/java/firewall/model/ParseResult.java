package firewall.model;

import java.util.List;
import java.util.Map;

/** Result of reading one firewall export. Unknown table/chain is an empty string. */
public record ParseResult(
        List<Rule> rules,
        Map<String, String> policies,
        List<SkippedLine> skipped
) {
    public ParseResult {
        rules = List.copyOf(rules);
        policies = Map.copyOf(policies);
        skipped = List.copyOf(skipped);
    }

    public record SkippedLine(
            int lineNumber,
            String raw,
            String reason,
            String table,
            String chain
    ) {}
}
