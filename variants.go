package assetsclient

import (
	"math"
	"slices"
	"strconv"
	"strings"
)

// VariantOriginal is the reserved variant name addressing the source
// asset itself: the full source for the "full" selector, or the crop
// region at native resolution for a crop selector. It is part of the URL
// contract rather than the configured variant set, and its rendition
// size is the selector region's own dimensions (SelectorSize).
const VariantOriginal = "original"

// Variant is a configured rendition variant, as served by the asset
// service's GetVariants RPC. The asset service owns variant geometry;
// URL-minting services use it to know which variants exist and to
// compute rendition size hints.
type Variant struct {
	// Name of the variant, used as the variant path segment.
	Name string
	// Kind is the asset kind the variant applies to, e.g. "image".
	Kind string
	// Max is the bounding box in pixels (longest side) for fit:inside
	// image variants.
	Max int
	// Width and Height are the fixed output size of fit:cover variants.
	Width  int
	Height int
	// Fit controls how an image is fitted: "inside" scales down into
	// the max bounding box (never upscaling); "cover" crops to the
	// width×height aspect around the selector's focus point and scales
	// to that size.
	Fit string
	// Public marks the variant as a public derivative: reachable with
	// non-expiring (exp=0) tokens.
	Public bool
	// Classes are the class names available as a {variant}-{class}
	// suffix, e.g. "wm" makes {variant}-wm a public watermarked
	// rendition.
	Classes []string
}

// Class is a rendition class as configured in the asset service: a
// modifier applied to a base variant via the {variant}-{class} suffix,
// e.g. the wm class turning preview into preview-wm.
type Class struct {
	// Name of the class, used as the {variant}-{class} suffix.
	Name string
	// Public marks renditions carrying this class as public
	// derivatives, reachable with non-expiring (exp=0) tokens signed
	// with the public key.
	Public bool
}

// Rendition is a resolved variant request: a base variant, optionally
// with a class applied via the {variant}-{class} suffix.
type Rendition struct {
	// Variant is the resolved base variant. Class renditions share
	// the base variant's kind and geometry.
	Variant Variant
	// Class is the applied class name, empty for a bare variant.
	Class string
	// Public reports whether the rendition is a public derivative:
	// its base variant or its applied class is public. Public
	// renditions are reachable with non-expiring exp=0 tokens signed
	// with the public key; everything else needs an expiring
	// delivery-key token.
	Public bool
}

// ResolveRendition turns a requested variant name into a rendition,
// mirroring the asset service's own resolution: a bare variant name
// resolves directly, and a {variant}-{class} name — split at the last
// hyphen, like the service does — applies the class when the base
// variant lists it as available and the class is declared. Returns
// false for unknown variants or classes the base variant doesn't offer.
func ResolveRendition(
	variants map[string]Variant, classes map[string]Class, name string,
) (Rendition, bool) {
	if v, ok := variants[name]; ok {
		return Rendition{
			Variant: v,
			Public:  v.Public,
		}, true
	}

	cut := strings.LastIndex(name, "-")
	if cut <= 0 {
		return Rendition{}, false
	}

	base, ok := variants[name[:cut]]
	if !ok {
		return Rendition{}, false
	}

	suffix := name[cut+1:]
	if !slices.Contains(base.Classes, suffix) {
		return Rendition{}, false
	}

	class, ok := classes[suffix]
	if !ok {
		return Rendition{}, false
	}

	return Rendition{
		Variant: base,
		Class:   suffix,
		Public:  base.Public || class.Public,
	}, true
}

// FitSize computes the pixel size of the variant rendition for an asset
// with the given source dimensions: scaled to fit inside the variant's
// bounding box, never upscaled. Returns false when the source dimensions
// or the variant bounding box are unknown.
func (v Variant) FitSize(srcWidth, srcHeight int) (int, int, bool) {
	if srcWidth < 1 || srcHeight < 1 || v.Max < 1 {
		return 0, 0, false
	}

	longest := max(srcWidth, srcHeight)
	if longest <= v.Max {
		return srcWidth, srcHeight, true
	}

	factor := float64(v.Max) / float64(longest)

	width := int(math.Round(float64(srcWidth) * factor))
	height := int(math.Round(float64(srcHeight) * factor))

	return width, height, true
}

// SelectorSize computes the source dimensions of a content selection:
// the full frame for "full", or the crop region for a soft crop
// selector, using the same inward pixel rounding as the asset service's
// image transformer. Returns false for other selectors, invalid crop
// rects, or unknown source dimensions.
func SelectorSize(selector string, srcWidth, srcHeight int) (int, int, bool) {
	if srcWidth < 1 || srcHeight < 1 {
		return 0, 0, false
	}

	if selector == "full" {
		return srcWidth, srcHeight, true
	}

	// A soft crop has four coordinates, optionally followed by a focus
	// point, which doesn't affect the region size.
	parts := strings.Split(selector, "-")
	if (len(parts) != 5 && len(parts) != 7) || parts[0] != "c" {
		return 0, 0, false
	}

	coords := make([]float64, 4)

	for i, part := range parts[1:5] {
		v, err := strconv.ParseFloat(part, 64)
		if err != nil {
			return 0, 0, false
		}

		coords[i] = v
	}

	x, y, w, h := coords[0], coords[1], coords[2], coords[3]

	if x < 0 || y < 0 || w <= 0 || h <= 0 || x+w > 1 || y+h > 1 {
		return 0, 0, false
	}

	// Inward pixel rounding, mirroring the transformer: the rect always
	// shrinks to whole pixels inside it.
	left := int(math.Ceil(x * float64(srcWidth)))
	top := int(math.Ceil(y * float64(srcHeight)))
	right := int(math.Floor((x + w) * float64(srcWidth)))
	bottom := int(math.Floor((y + h) * float64(srcHeight)))

	if right-left < 1 || bottom-top < 1 {
		return 0, 0, false
	}

	return right - left, bottom - top, true
}
