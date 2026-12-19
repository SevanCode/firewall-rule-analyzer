package firewall.model;

public class PortRange {
    private final int start;
    private final int end;

    // maximum and minimum port numbers for tcp/udp protocols
    private static final int MINIMUM_PORT_NUMBER = 0;
    private static final int MAXIMUM_PORT_NUMBER = 65535;

    public PortRange(int start, int end){
        if (start < MINIMUM_PORT_NUMBER || end > MAXIMUM_PORT_NUMBER ||
                (start > end))
            throw new IllegalArgumentException("Invalid port range");
        else {
            this.start = start;
            this.end = end;
        }
    }

    public int getStart(){
        return this.start;
    }

    public int getEnd(){
        return this.end;
    }

    public int size(){
        return (end - start) + 1;
    }

    public boolean contains(int port){
        return port >= start && port <= end;
    }

    public boolean covers(PortRange other){
        return other.start >= this.start && other.end <= this.end;
    }

    public boolean overlaps(PortRange other){
        return !(this.start > other.end || this.end < other.start);
    }

    @Override
    public String toString(){
        if (start == end)
            return Integer.toString(start);
        else
            return start + ":" + end;
    }

}
