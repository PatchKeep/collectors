// Package scripts embeds the offline inventory helper so single-binary
// PatchKeep CLI downloads work without a separate script download.
package scripts

import _ "embed"

// InventoryScript holds the exact bytes of scripts/patchkeep-inventory.sh.
//
//go:embed patchkeep-inventory.sh
var InventoryScript []byte
