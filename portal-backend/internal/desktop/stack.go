// Package desktop centralise la sélection de la pile de bureau invitée
// (KasmVNC historique ou Selkies POC) lue depuis VDI_DESKTOP_STACK.
package desktop

import "os"

const (
	StackKasmVNC = "kasmvnc"
	StackSelkies = "selkies"
)

// Current retourne la pile sélectionnée. Toute valeur autre que "selkies"
// retombe sur kasmvnc : une variable absente ou mal orthographiée ne doit
// jamais couper l'accès console en production.
func Current() string {
	if os.Getenv("VDI_DESKTOP_STACK") == StackSelkies {
		return StackSelkies
	}
	return StackKasmVNC
}
