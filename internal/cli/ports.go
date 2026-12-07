package cli

import (
	"fmt"
	"strconv"
	"strings"
)

// topPorts covers the services most often exposed on public hosts.
var topPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
	1433, 1521, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017,
}

// parsePorts accepts "top", a range like "1-1024", or a list like "22,80,443".
func parsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "top" {
		return topPorts, nil
	}

	if strings.Contains(spec, "-") {
		bounds := strings.SplitN(spec, "-", 2)
		lo, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
		hi, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
		if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
			return nil, fmt.Errorf("invalid port range %q", spec)
		}
		ports := make([]int, 0, hi-lo+1)
		for p := lo; p <= hi; p++ {
			ports = append(ports, p)
		}
		return ports, nil
	}

	var ports []int
	for _, s := range strings.Split(spec, ",") {
		p, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q", s)
		}
		ports = append(ports, p)
	}
	return ports, nil
}
