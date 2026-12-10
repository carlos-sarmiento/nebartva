package httpapi

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// Astryx installs its popover fallback rules (@position-try) as an injected
// <style> element unless an element with id astryx-layer-slide-rules already
// exists. The operator CSP (style-src 'self') blocks injected styles, so the
// build ships the rules as a static stylesheet under that id. A rebuild that
// loses the link would bring back the CSP violation and the broken fallbacks.
func TestOperatorUIShipsAstryxLayerRulesAsAStaticStylesheet(t *testing.T) {
	index, err := fs.ReadFile(operatorUI, "ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	link := regexp.MustCompile(`<link rel="stylesheet" id="astryx-layer-slide-rules" href="/operator/(assets/astryx-layer-rules-[0-9a-f]+\.css)">`).FindSubmatch(index)
	if link == nil {
		t.Fatal("index.html does not link the static Astryx layer rules under their id")
	}
	sheet, err := fs.ReadFile(operatorUI, "ui/"+string(link[1]))
	if err != nil {
		t.Fatalf("linked layer rules are not embedded: %v", err)
	}
	if strings.Count(string(sheet), "@position-try") < 10 {
		t.Fatal("linked layer rules carry no @position-try rules")
	}
	if strings.Contains(string(index), "<style") {
		t.Fatal("index.html carries an inline style the CSP would block")
	}
}
