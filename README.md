# AndroidDNS.go

fix Golang default DNS resolver on Android when CGO_ENABLED is not true

## Usage

```go
package main

import (
	"fmt"
	"net"

	androiddns "github.com/lovemilk2333/androiddns.go"
)

func main() {
	androiddns.MustAutoReplace()
	// EQUALS
	// if runtime.GOOS == "android" && !androiddns.CGO_ENABLED {
	//     if err := androiddns.ReplaceDNSResolver(false); err != nil {
	//         panic(err)
	//     }
	// }

	// query DNS as normal
	ips, err := net.LookupHost("example.com")
	if err != nil {
		panic(err)
	}

	fmt.Printf("%v\n", ips)
}
```
