package assetsclient_test

import (
	"testing"

	assetsclient "github.com/ttab/elephant-assets-client"
)

func TestResolveRendition(t *testing.T) {
	variants := map[string]assetsclient.Variant{
		"preview": {
			Name: "preview", Kind: "image", Max: 1024,
			Classes: []string{"wm"},
		},
		"thumbnail": {
			Name: "thumbnail", Kind: "image", Max: 256,
			Public: true,
		},
		"two-part": {
			Name: "two-part", Kind: "image", Max: 512,
			Classes: []string{"wm"},
		},
	}

	classes := map[string]assetsclient.Class{
		"wm": {Name: "wm", Public: true},
	}

	cases := map[string]struct {
		name   string
		base   string
		class  string
		public bool
		ok     bool
	}{
		"bare variant":         {name: "preview", base: "preview", ok: true},
		"public bare variant":  {name: "thumbnail", base: "thumbnail", public: true, ok: true},
		"class rendition":      {name: "preview-wm", base: "preview", class: "wm", public: true, ok: true},
		"hyphenated base":      {name: "two-part-wm", base: "two-part", class: "wm", public: true, ok: true},
		"undeclared class":     {name: "thumbnail-wm"},
		"unknown class":        {name: "preview-xl"},
		"unknown variant":      {name: "gigantic"},
		"class without base":   {name: "wm"},
		"bare hyphen prefix":   {name: "-wm"},
		"inner split rejected": {name: "two-wm"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r, ok := assetsclient.ResolveRendition(
				variants, classes, tc.name)

			if ok != tc.ok {
				t.Fatalf("got ok=%t, want %t", ok, tc.ok)
			}

			if !ok {
				return
			}

			if r.Variant.Name != tc.base {
				t.Errorf("got base %q, want %q",
					r.Variant.Name, tc.base)
			}

			if r.Class != tc.class {
				t.Errorf("got class %q, want %q", r.Class, tc.class)
			}

			if r.Public != tc.public {
				t.Errorf("got public=%t, want %t",
					r.Public, tc.public)
			}
		})
	}
}
