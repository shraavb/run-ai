/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package dao

import (
	"fmt"

	"github.com/dsx-ai-factory/run-ai/runai-common-packages/runaidb/orm"
	"gorm.io/gorm"
)

// Preserve Postgres error translation and savepoints when wrapping the dialector.
type postgresDialector interface {
	gorm.Dialector
	gorm.ErrorTranslator
	gorm.SavePointerDialectorInterface
}

type redactingDialector struct{ postgresDialector }

func (redactingDialector) Explain(query string, _ ...any) string {
	return query
}

// redactSQLArguments keeps bound values out of this session's GORM logs and
// OpenTelemetry traces, which both call Explain to render queries.
func redactSQLArguments(db orm.DB) error {
	actual := db.Actual()
	dialector, ok := actual.Dialector.(postgresDialector)
	if !ok {
		return fmt.Errorf("unexpected database dialector %T", actual.Dialector)
	}
	actual.Dialector = redactingDialector{dialector}
	return nil
}
