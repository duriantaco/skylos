package vta

import (
	"go/ast"
	"go/types"
	"reflect"
	"slices"
	"strings"
)

type jsonEncoding struct {
	value           tpgNode
	caller, pkgPath string
	lit             *ast.FuncLit
}

// A callback can return the encoded struct through any. Wait for its
// concrete types and attach implicit IsZero calls to the encoding site.
func (b *builder) linkJSONMethods(state map[tpgNode]*valueSet) {
	for _, site := range b.jsonEncodings {
		values := state[site.value]
		if values == nil {
			continue
		}
		for key := range values.types {
			for _, target := range jsonZeroMethods(b.concreteTypes[key]) {
				if b.inModuleFuncs[target] != nil {
					b.recordCallEdge(site.caller, site.lit, site.pkgPath, target)
				}
			}
		}
	}
}

func jsonZeroMethods(t types.Type) []string {
	if t == nil {
		return nil
	}
	st, ok := derefType(t).Underlying().(*types.Struct)
	if !ok {
		return nil
	}
	for _, name := range []string{"MarshalJSON", "MarshalText"} {
		if fn, _, _ := types.LookupFieldOrMethod(t, false, nil, name); fn != nil {
			return nil
		}
	}
	// Limit this to unambiguous, directly encoded fields.
	count := make(map[string]int)
	methods := make(map[string]string)
	for i := 0; i < st.NumFields(); i++ {
		field := st.Field(i)
		tag := reflect.StructTag(st.Tag(i)).Get("json")
		if field.Embedded() {
			return nil
		}
		if !field.Exported() || tag == "-" {
			continue
		}
		name, options, _ := strings.Cut(tag, ",")
		if name == "" {
			name = field.Name()
		}
		count[name]++
		if !slices.Contains(strings.Split(options, ","), "omitzero") {
			continue
		}
		// encoding/json makes an addressable copy for pointer methods.
		obj, _, _ := types.LookupFieldOrMethod(field.Type(), true, nil, "IsZero")
		if fn, ok := obj.(*types.Func); ok {
			sig := fn.Type().(*types.Signature)
			if sig.Params().Len() == 0 && sig.Results().Len() == 1 && types.Identical(sig.Results().At(0).Type(), types.Typ[types.Bool]) {
				methods[name] = FuncKey(fn)
			}
		}
	}
	var targets []string
	for name, target := range methods {
		if count[name] == 1 {
			targets = append(targets, target)
		}
	}
	return targets
}
