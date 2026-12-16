/*
 * SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package gvk_compliance

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/dsx-ai-factory/run-ai/runai-application-packages/jsonutils/gojsonq"
	policyApi "github.com/dsx-ai-factory/run-ai/runai-clients/policy-service-client/generated"
	"github.com/dsx-ai-factory/run-ai/runai-common-packages/runaictx"
)

type UserGroupAttribute string

const (
	UIDAttribute                UserGroupAttribute = "uid"
	GIDAttribute                UserGroupAttribute = "gid"
	SupplementalGroupsAttribute UserGroupAttribute = "supplementalGroups"

	securityContextKey = "securityContext"
)

var idpTokenAttributes = map[UserGroupAttribute]struct {
	claim runaictx.ContextField
	field string
}{
	UIDAttribute:                {runaictx.CfUId, "runAsUser"},
	GIDAttribute:                {runaictx.CfGId, "runAsGroup"},
	SupplementalGroupsAttribute: {runaictx.CfSupplementalGroups, "supplementalGroups"},
}

// ParseIdPTokenSource returns an attribute for a KeyValue token source.
// Custom formatters can use fromIdpToken as the name of a literal argument.
func ParseIdPTokenSource(args map[string]any, builtin string) (UserGroupAttribute, error) {
	raw, found := args["fromIdpToken"]
	if !found || builtin != KeyValueBuiltin {
		return "", nil
	}
	if _, found := args["value"]; found {
		return "", errors.New("specify exactly one of value or fromIdpToken")
	}
	if len(args) != 1 {
		return "", errors.New("fromIdpToken cannot be combined with other formatter arguments")
	}
	name, _ := raw.(string)
	attribute := UserGroupAttribute(name)
	if _, valid := idpTokenAttributes[attribute]; !valid {
		return "", errors.New("fromIdpToken must be uid, gid or supplementalGroups")
	}
	return attribute, nil
}

func ValidateIdPTokenMapping(attribute UserGroupAttribute, specRef string, hasArrayKey bool) error {
	path := securityContextKey + "." + idpTokenAttributes[attribute].field
	if specRef != path {
		return fmt.Errorf("fromIdpToken %q requires a mapping to %s", attribute, path)
	}
	// The IdP token supplies a value without a key to select an array entry.
	if hasArrayKey {
		return errors.New("fromIdpToken does not support keyed arrays")
	}
	return nil
}

func newValueEnforcement(ctx context.Context, rule *ResolvedRule, args map[string]any, overwrite bool) (Enforcement, *policyApi.Error) {
	formatter := rule.variation.GetFormatter()
	attribute, err := ParseIdPTokenSource(args, formatter.GetBuiltin())
	if err != nil {
		return nil, idpTokenRuleError(rule.rule.Field, err.Error())
	}
	if attribute == "" {
		return &SetEnforcement{value: args, overwrite: overwrite}, nil
	}
	if err := ValidateIdPTokenMapping(attribute, rule.variation.GetSpecRef(), formatter.ArrayKey.Get() != nil); err != nil {
		return nil, idpTokenRuleError(rule.rule.Field, err.Error())
	}

	value, found := idpTokenValue(ctx, attribute, overwrite)
	if !found {
		return nil, nil
	}
	return &idpTokenEnforcement{
		field: idpTokenAttributes[attribute].field, value: gojsonq.NormalizeNumbers(value), overwrite: overwrite,
	}, nil
}

func idpTokenValue(ctx context.Context, attribute UserGroupAttribute, allowEmptyGroups bool) (any, bool) {
	claim := runaictx.GetString(ctx, idpTokenAttributes[attribute].claim)
	if claim == nil || *claim == "" {
		return nil, false
	}
	if attribute != SupplementalGroupsAttribute {
		id, err := strconv.ParseInt(*claim, 10, 64)
		return id, err == nil
	}
	// Gateway Hub forwards an explicit empty groups list as "[]".
	if *claim == "[]" {
		return []any{}, allowEmptyGroups
	}
	var ids []any
	for group := range strings.SplitSeq(*claim, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(group), 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	return ids, len(ids) > 0
}

func idpTokenRuleError(field, message string) *policyApi.Error {
	return policyApi.NewError(http.StatusBadRequest, fmt.Sprintf("field %s: %s", field, message))
}

type idpTokenEnforcement struct {
	field     string
	value     any
	overwrite bool
}

func (e *idpTokenEnforcement) Exec(fieldName string, _ *ResolvedRule, _ []any, value any) *policyApi.Error {
	if value == nil {
		return nil
	}
	object, ok := value.(map[string]any)
	if !ok || object == nil {
		return idpTokenRuleError(fieldName, "fromIdpToken requires a selector that matches an object")
	}
	security, ok := object[securityContextKey].(map[string]any)
	if !ok && object[securityContextKey] != nil {
		return idpTokenRuleError(fieldName, "fromIdpToken requires securityContext to be an object")
	}
	if !e.overwrite && security[e.field] != nil {
		return nil
	}
	// A token SET replaces the supplemental groups list so it matches the claim.
	security = maps.Clone(security)
	if security == nil {
		security = make(map[string]any, 1)
	}
	resolved := e.value
	if groups, ok := resolved.([]any); ok {
		resolved = slices.Clone(groups)
	}
	security[e.field] = resolved
	object[securityContextKey] = security
	return nil
}
