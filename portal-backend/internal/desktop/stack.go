// Package desktop centralise la sélection de la pile de bureau invitée
// (Selkies par défaut, KasmVNC conservé pour le rollback) lue depuis
// VDI_DESKTOP_STACK.
package desktop

import "os"

const (
	StackKasmVNC = "kasmvnc"
	StackSelkies = "selkies"
)

// Current retourne la pile sélectionnée. Seule la valeur exacte "kasmvnc"
// active le rollback KasmVNC : une variable absente, vide, mal orthographiée
// ou toute autre valeur retombe sur Selkies, pile de bureau par défaut.
func Current() string {
	if os.Getenv("VDI_DESKTOP_STACK") == StackKasmVNC {
		return StackKasmVNC
	}
	return StackSelkies
}
