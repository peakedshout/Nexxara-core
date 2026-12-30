package editor

import "github.com/peakedshout/Nexxara-core/pkg/model"

type EditViewUnit[T any] struct {
	Path   string          `json:"path"`
	Tag    model.ConfigTag `json:"tag"`
	Config T               `json:"config"`
}

type EditView struct {
	Service []EditViewUnit[*model.ServiceConfig] `json:"service"`
}
