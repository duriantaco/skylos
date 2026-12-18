package symbols

import (
	"go/types"
	"strings"
)

// declaredNames holds the graph names of the scanned declarations, with each
// receiver spelled as in the source.
type declaredNames struct {
	all       map[string]bool
	receivers map[string][]string // methods by "dir.Receiver"
	aliased   map[*types.Package]map[*types.Named]map[string]string
}

func newDeclaredNames(defs []Def) *declaredNames {
	names := &declaredNames{
		all:       map[string]bool{},
		receivers: map[string][]string{},
		aliased:   map[*types.Package]map[*types.Named]map[string]string{},
	}
	for _, def := range defs {
		names.all[def.Name] = true
		if dot := strings.LastIndex(def.Name, "."); dot > 0 {
			names.receivers[def.Name[:dot]] = append(names.receivers[def.Name[:dot]], def.Name[dot+1:])
		}
	}
	return names
}

// throughAliases lists the methods of a type that are declared on an alias of
// it. Sorting the names of a large package is slow, so each is read only once.
func (d *declaredNames) throughAliases(base *types.Named, pkgDir string) map[string]string {
	pkg := base.Obj().Pkg()
	if byType, ok := d.aliased[pkg]; ok {
		return byType[base]
	}
	byType := map[*types.Named]map[string]string{}
	d.aliased[pkg] = byType
	for _, written := range pkg.Scope().Names() {
		alias, ok := pkg.Scope().Lookup(written).(*types.TypeName)
		if !ok || !alias.IsAlias() {
			continue
		}
		receiver := qname(pkgDir, written)
		of := receiverBase(alias.Type())
		if of == nil || of.Obj().Pkg() != pkg || types.IsInterface(of) {
			continue
		}
		for _, method := range d.receivers[receiver] {
			if byType[of] == nil {
				byType[of] = map[string]string{}
			}
			byType[of][method] = receiver + "." + method
		}
	}
	return byType[base]
}
