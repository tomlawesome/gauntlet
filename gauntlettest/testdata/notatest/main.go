// Command notatest calls UseCheapPasswordHashes outside a test binary,
// which must panic before SWITCHED is printed.
package main

import (
	"fmt"
	"testing"

	"github.com/tomlawesome/gauntlet/gauntlettest"
)

func main() {
	gauntlettest.UseCheapPasswordHashes(&testing.M{})
	fmt.Println("SWITCHED")
}
