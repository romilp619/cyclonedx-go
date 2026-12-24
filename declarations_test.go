// This file is part of CycloneDX Go
//
// Licensed under the Apache License, Version 2.0 (the “License”);
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an “AS IS” BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OWASP Foundation. All Rights Reserved.

package cyclonedx

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDeclarationEvidenceClassificationJSON(t *testing.T) {
	in := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "version": 1,
  "declarations": {
    "evidence": [
      {
        "bom-ref": "evidence-1",
        "propertyName": "x",
        "data": [
          {
            "name": "logs",
            "classification": "confidential"
          }
        ]
      }
    ]
  }
}`
	assertValidBOM(t, []byte(in), BOMFileFormatJSON, SpecVersion1_7)

	var bom BOM
	require.NoError(t, NewBOMDecoder(strings.NewReader(in), BOMFileFormatJSON).Decode(&bom))
	require.NotNil(t, bom.Declarations)
	require.NotNil(t, bom.Declarations.Evidence)
	require.Len(t, *bom.Declarations.Evidence, 1)
	require.NotNil(t, (*bom.Declarations.Evidence)[0].Data)
	require.Len(t, *(*bom.Declarations.Evidence)[0].Data, 1)
	require.Equal(t, "confidential", (*(*bom.Declarations.Evidence)[0].Data)[0].Classification)

	buf := bytes.Buffer{}
	require.NoError(t, NewBOMEncoder(&buf, BOMFileFormatJSON).Encode(&bom))
	assertValidBOM(t, buf.Bytes(), BOMFileFormatJSON, SpecVersion1_7)

	var encoded map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &encoded))
	declarations := encoded["declarations"].(map[string]any)
	evidence := declarations["evidence"].([]any)
	data := evidence[0].(map[string]any)["data"].([]any)
	require.Equal(t, "confidential", data[0].(map[string]any)["classification"])
}

func TestDeclarationEvidenceClassificationXML(t *testing.T) {
	in := `<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="library">
      <name>keep-me</name>
    </component>
  </components>
  <declarations>
    <evidence>
      <evidence bom-ref="evidence-1">
        <propertyName>x</propertyName>
        <data>
          <name>logs</name>
          <classification>confidential</classification>
        </data>
      </evidence>
    </evidence>
  </declarations>
  <definitions>
    <standards>
      <standard bom-ref="std-ref-1">
        <name>CycloneDX</name>
        <version>1.6</version>
        <description>A full-stack Bill of Materials standard.</description>
        <owner>OWASP</owner>
      </standard>
    </standards>
  </definitions>
</bom>`
	assertValidBOM(t, []byte(in), BOMFileFormatXML, SpecVersion1_6)

	var bom BOM
	require.NoError(t, NewBOMDecoder(strings.NewReader(in), BOMFileFormatXML).Decode(&bom))
	require.NotNil(t, bom.Declarations)
	require.NotNil(t, bom.Declarations.Evidence)
	require.Len(t, *bom.Declarations.Evidence, 1)
	require.NotNil(t, (*bom.Declarations.Evidence)[0].Data)
	require.Len(t, *(*bom.Declarations.Evidence)[0].Data, 1)
	require.Equal(t, "confidential", (*(*bom.Declarations.Evidence)[0].Data)[0].Classification)
	require.NotNil(t, bom.Components)
	require.Len(t, *bom.Components, 1)
	require.Equal(t, "keep-me", (*bom.Components)[0].Name)
	require.NotNil(t, bom.Definitions)
	require.NotNil(t, bom.Definitions.Standards)
	require.Len(t, *bom.Definitions.Standards, 1)
	require.Equal(t, "CycloneDX", (*bom.Definitions.Standards)[0].Name)

	buf := bytes.Buffer{}
	require.NoError(t, NewBOMEncoder(&buf, BOMFileFormatXML).Encode(&bom))
	assertValidBOM(t, buf.Bytes(), BOMFileFormatXML, SpecVersion1_6)
	require.Contains(t, buf.String(), "<classification>confidential</classification>")
	require.NotContains(t, buf.String(), "<dataflow")
}

func TestDeclarationEvidenceClassificationRoundTrip(t *testing.T) {
	data := []EvidenceData{
		{
			Name:           "logs",
			Classification: "confidential",
		},
	}
	evidence := []DeclarationEvidence{
		{
			BOMRef:       "evidence-1",
			PropertyName: "x",
			Data:         &data,
		},
	}

	bom := NewBOM()
	bom.Declarations = &Declarations{Evidence: &evidence}

	t.Run("JSON", func(t *testing.T) {
		buf := bytes.Buffer{}
		require.NoError(t, NewBOMEncoder(&buf, BOMFileFormatJSON).Encode(bom))
		assertValidBOM(t, buf.Bytes(), BOMFileFormatJSON, SpecVersion1_7)

		var decoded BOM
		require.NoError(t, NewBOMDecoder(&buf, BOMFileFormatJSON).Decode(&decoded))
		require.Equal(t, "confidential", (*(*decoded.Declarations.Evidence)[0].Data)[0].Classification)
	})

	t.Run("XML", func(t *testing.T) {
		xmlBOM := *bom
		xmlBOM.SpecVersion = SpecVersion1_6
		xmlBOM.XMLNS = xmlNamespaces[SpecVersion1_6]
		xmlBOM.JSONSchema = ""

		buf := bytes.Buffer{}
		require.NoError(t, NewBOMEncoder(&buf, BOMFileFormatXML).Encode(&xmlBOM))
		assertValidBOM(t, buf.Bytes(), BOMFileFormatXML, SpecVersion1_6)
		require.Contains(t, buf.String(), "<classification>confidential</classification>")

		var decoded BOM
		require.NoError(t, NewBOMDecoder(&buf, BOMFileFormatXML).Decode(&decoded))
		require.Equal(t, "confidential", (*(*decoded.Declarations.Evidence)[0].Data)[0].Classification)
	})
}
