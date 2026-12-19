package firewall.model;
import java.util.List;
import java.util.Map;

public class Rule {
    private final int lineNumber;

    private final String table;
    private final String chain;
    private final String protocol;

    private final List<Network> sources;
    private final List<PortRange> ports;

    private final Map<String, String> extras;

    private final String target;
    private final List<String> targetArgs;

    private final String raw;

    public Rule(int lineNumber, String table, String chain, String protocol,
                List<Network> sources, List<PortRange> ports, Map<String, String> extras,
                String target, List<String> targetArgs, String raw){
        if (lineNumber >= 1
                && table != null && !table.isBlank()
                && chain != null && !chain.isBlank()
                && protocol != null && !protocol.isBlank()
                && target != null && !target.isBlank()
                && raw != null && !raw.isBlank()
                && sources != null
                && ports != null
                && extras != null
                && targetArgs != null) {

            this.lineNumber = lineNumber;
            this.table = table;
            this.chain = chain;
            this.protocol = protocol;
            this.target = target;
            this.raw = raw;
            this.sources = List.copyOf(sources);
            this.ports = List.copyOf(ports);
            this.extras = Map.copyOf(extras);
            this.targetArgs = List.copyOf(targetArgs);
        } else
            throw new IllegalArgumentException("Invalid Firewall rule");
    }

    public int getLineNumber(){
        return this.lineNumber;
    }

    public String getTable(){
        return this.table;
    }

    public String getChain(){
        return this.chain;
    }

    public String getProtocol(){
        return this.protocol;
    }

    public List<Network> getSources(){
        return this.sources;
    }

    public List<PortRange> getPorts(){
        return this.ports;
    }

    public Map<String, String> getExtras(){
        return this.extras;
    }

    public String getTarget(){
        return this.target;
    }

    public List<String> getTargetArgs(){
        return this.targetArgs;
    }

    public String getRaw(){
        return this.raw;
    }

    public String getScope(){
        return this.table + "/" + this.chain;
    }

    public boolean isAnySource(){
        return sources.isEmpty();
    }

    public boolean isAnyPort(){
        return ports.isEmpty();
    }

    public boolean isFilteringDecision(){
        return switch (this.target) {
            case "ACCEPT", "DROP", "REJECT" -> true;
            default -> false;
        };
    }

    @Override
    public String toString(){
        return "Line " + this.lineNumber + ": " + this.raw;
    }


}
