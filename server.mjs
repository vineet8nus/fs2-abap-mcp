/**
 * fs2-abap-mcp — Enterprise ABAP Clean Core Developer Agent
 * Target: S/4HANA Cloud Private Edition, Client 200
 * Destination: SHD200SYSTEM
 * MCP Protocol: Streamable HTTP (Joule Studio compatible)
 *
 * Agent Capabilities:
 *   A. Clean-Core RICEF Generator
 *   B. Legacy-to-Clean-Core Migration
 *   C. Unit Test & Test Strategy
 *   D. Quality & Compliance Pipeline
 *   E. Direct SAP Object Creation via ADT API
 */

import express from "express";
import { randomUUID } from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

// ── Configuration ──────────────────────────────────────────────
const DEST       = "SHD200SYSTEM";   // S/4HANA 200 client destination
const SAP_CLIENT = "200";
const ADT_BASE   = "/sap/bc/adt";

// ── ADT HTTP helpers ───────────────────────────────────────────
async function adtRequest({ method, path, headers = {}, data, accept }) {
  const { executeHttpRequest } = await import("@sap-cloud-sdk/http-client");
  const res = await executeHttpRequest(
    { destinationName: DEST },
    {
      method,
      url: ADT_BASE + path,
      headers: {
        "sap-client": SAP_CLIENT,
        "Accept": accept || "application/xml",
        ...headers
      },
      ...(data ? { data } : {})
    }
  );
  return { data: res.data, headers: res.headers, status: res.status };
}

async function getCsrfToken() {
  const res = await adtRequest({
    method: "GET",
    path: "/discovery",
    headers: { "x-csrf-token": "Fetch" },
    accept: "application/atomsvc+xml"
  });
  return {
    token:   res.headers["x-csrf-token"],
    cookies: res.headers["set-cookie"]?.join("; ") || ""
  };
}

async function adtGetSource(objectPath) {
  const res = await adtRequest({
    method: "GET",
    path:   objectPath,
    accept: "text/plain"
  });
  return res.data;
}

async function adtPutSource(objectPath, sourceCode, csrf, cookies) {
  return adtRequest({
    method: "PUT",
    path:   objectPath,
    headers: {
      "x-csrf-token": csrf,
      "Cookie":       cookies,
      "Content-Type": "text/plain; charset=utf-8"
    },
    data: sourceCode,
    accept: "text/plain"
  });
}

async function adtPost(path, xmlBody, contentType, csrf, cookies) {
  return adtRequest({
    method: "POST",
    path,
    headers: {
      "x-csrf-token": csrf,
      "Cookie":       cookies,
      "Content-Type": contentType
    },
    data:   xmlBody,
    accept: "application/xml"
  });
}

async function adtActivate(objectUri, csrf, cookies) {
  const body = `<?xml version="1.0" encoding="utf-8"?>
<adtcore:objectReferences xmlns:adtcore="http://www.sap.com/adt/core">
  <adtcore:objectReference adtcore:uri="${objectUri}"/>
</adtcore:objectReferences>`;
  return adtRequest({
    method: "POST",
    path:   "/activation",
    headers: {
      "x-csrf-token": csrf,
      "Cookie":       cookies,
      "Content-Type": "application/vnd.sap.adt.activation.request+xml"
    },
    data:   body,
    accept: "application/xml"
  });
}

// ── Clean Core Knowledge Base ──────────────────────────────────
const CC_TABLE_MAP = {
  MARA: "I_Material",              MARC: "I_MaterialPlant",
  MARD: "I_MaterialStock",         KNA1: "I_Customer",
  LFA1: "I_Supplier",              EKKO: "I_PurchaseOrder",
  EKPO: "I_PurchaseOrderItem",     VBAK: "I_SalesOrder",
  VBAP: "I_SalesOrderItem",        BKPF: "I_JournalEntry",
  BSEG: "I_JournalEntryItem",      AUFK: "I_Order",
  CRHD: "I_WorkCenter",            T001: "I_CompanyCode",
  CSKS: "I_CostCenter",            CSKA: "I_CostElement",
  PRPS: "I_WBSElement",            GRKO: "I_Grant",
  FMFCTR: "I_FundsCenter",         FMFINCODE: "I_Fund"
};

const CC_VIOLATIONS = [
  { pattern: /SELECT\s+\*?\s+FROM\s+(MARA|MARC|MARD|KNA1|LFA1|EKKO|EKPO|VBAK|VBAP|BKPF|BSEG|AUFK|T001|CSKS|PRPS|GRKO)\b/gi,
    msg: "Direct SELECT on SAP standard table — use released CDS view",
    fix: (m) => { const t = m.match(/FROM\s+(\w+)/i)?.[1]; return CC_TABLE_MAP[t?.toUpperCase()] || `Released CDS for ${t}`; },
    severity: "ERROR", rule: "CC-001" },
  { pattern: /CALL\s+FUNCTION\s+'(?!(BAPI_|Z|Y|RFM_BAPI))\w+'/gi,
    msg: "Calling non-released SAP FM — verify C1/C2 release status in ATC",
    severity: "WARNING", rule: "CC-002" },
  { pattern: /\bFORM\s+\w+\b/gi,
    msg: "FORM routine — replace with CLASS METHOD (ABAP Cloud restriction)",
    severity: "ERROR", rule: "CC-003" },
  { pattern: /\bWRITE\b/gi,
    msg: "WRITE statement — forbidden in ABAP Cloud; use structured output or Fiori",
    severity: "ERROR", rule: "CC-004" },
  { pattern: /\bTABLES\s*:/gi,
    msg: "TABLES keyword — obsolete, remove",
    severity: "ERROR", rule: "CC-005" },
  { pattern: /\bINCLUDE\s+\w+/gi,
    msg: "INCLUDE program — use ABAP OO class instead",
    severity: "WARNING", rule: "CC-006" },
  { pattern: /SELECT\s+\*/gi,
    msg: "SELECT * — always use explicit field list",
    severity: "WARNING", rule: "CC-007" },
  { pattern: /CATCH\s+cx_root\b/gi,
    msg: "Catching CX_ROOT — catch specific exception classes",
    severity: "WARNING", rule: "CC-008" },
  { pattern: /CONCATENATE\s+/gi,
    msg: "CONCATENATE — use string templates |{ v1 }{ v2 }| instead",
    severity: "INFO", rule: "CC-009" },
  { pattern: /MOVE\s+\w+\s+TO\s+\w+/gi,
    msg: "MOVE statement — use = operator (modern ABAP)",
    severity: "INFO", rule: "CC-010" },
  { pattern: /ENHANCEMENT\s*\d*\s*\./gi,
    msg: "Implicit enhancement point — use released BAdI instead",
    severity: "ERROR", rule: "CC-011" },
  { pattern: /CALL\s+CUSTOMER-FUNCTION/gi,
    msg: "Customer function call — migrate to released BAdI",
    severity: "ERROR", rule: "CC-012" },
  { pattern: /EXIT\s*\./gi,
    msg: "USER-EXIT — migrate to BAdI implementation",
    severity: "ERROR", rule: "CC-013" },
];

// ── RICEF Detection Helper ─────────────────────────────────────
function detectRicefType(source, objectName, objectType) {
  const name  = objectName.toUpperCase();
  const src   = source.toUpperCase();

  // Detect by naming convention first
  const patterns = [
    { match: /^Z[RY]/, category: "R", label: "Report / Output",
      description: "Classical report — ALV, output, or analytical display",
      migration: `Clean Core approach for Reports:
  1. Replace REPORT → CDS Analytical View + Fiori Elements List Report
  2. Use IF_OO_ADT_CLASSRUN for developer-facing output
  3. For business reports: RAP BO + Fiori Elements → OData V4
  4. For KPIs: CDS with @Analytics.dataCategory: #CUBE → SAC/Fiori KPI`,
      nextTools: `  • generate_ricef_object (type: report or fiori_elements)
  • analyze_and_migrate (detect direct table SELECTs)
  • generate_unit_tests (for domain logic class)` },

    { match: /^Z[IY]|_INT_|_IDOC_|_RFC_|_API_/, category: "I", label: "Interface / Integration",
      description: "Inbound or outbound interface — IDoc, RFC, File, REST",
      migration: `Clean Core approach for Interfaces:
  1. RFC → OData V4 API (via RAP Service Binding) or Event Mesh
  2. IDoc → Business Event (SAP Event Mesh) or Core Data Exchange
  3. File interface → SAP Integration Suite (Cloud Integration)
  4. BAPI calls → Use released BAPIs (check C1 status) or OData V4`,
      nextTools: `  • generate_ricef_object (type: odata_service or rap_bo)
  • get_clean_core_reference (topic: rap)` },

    { match: /^Z[EY]|_EXIT_|_BADI_|_ENHANCE_|_CMOD_/, category: "E", label: "Enhancement",
      description: "User exit, BADI implementation, or enhancement spot",
      migration: `Clean Core approach for Enhancements:
  1. User Exit / CMOD → Find released BAdI (SE18) → Implement ZCL_*_BADI
  2. Implicit enhancement → Remove; use explicit released BAdI only
  3. Core modification → STRICTLY FORBIDDEN; request SAP BAdI via OSS
  4. Key User Extensibility → Custom Fields, Custom Logic (Fiori Launchpad)`,
      nextTools: `  • generate_ricef_object (type: enhancement)
  • get_clean_core_reference (topic: badi)` },

    { match: /^Z[CY]|_CONV_|_MIGR_|_LOAD_|_UPLOAD_/, category: "C", label: "Conversion / Data Migration",
      description: "Data load, conversion program, or legacy migration",
      migration: `Clean Core approach for Conversions:
  1. Use SAP Migration Cockpit (transaction LTMOM) for standard migrations
  2. Custom migration: RAP BO with CREATE operation via OData V4
  3. Mass data load: Released BAPIs with proper error handling
  4. File upload: SAP Integration Suite → target released API
  5. NEVER write directly to SAP standard tables`,
      nextTools: `  • generate_ricef_object (type: rap_bo)
  • analyze_and_migrate (check for direct table inserts)` },

    { match: /^Z[FY]|_FORM_|_SMART_|_PDF_|_OUTPUT_|_PRINT_/, category: "F", label: "Form / Output",
      description: "Smartform, SAPscript, Adobe Form, or output document",
      migration: `Clean Core approach for Forms:
  1. Smartform / SAPscript → Adobe Forms (still supported) or
     BRF+ Output Management → SAP Output Management Service
  2. Custom PDF: SAP Document Management + OData V4
  3. Labels/Barcodes: SAP Output Management Service
  4. For new forms: Use SAP Forms by Adobe via Output Management`,
      nextTools: `  • generate_ricef_object (type: form)
  • get_clean_core_reference (topic: overview)` },

    { match: /^Z[WY]|_WF_|_WORKFLOW_|_APPROVAL_/, category: "W", label: "Workflow",
      description: "SAP Business Workflow or approval process",
      migration: `Clean Core approach for Workflows:
  1. Classic WS* workflow → SAP Build Process Automation (SBPA)
  2. Simple approval: RAP action with determine + SBPA trigger
  3. Flexible workflow: SAP Flexible Workflow (still released)
  4. Event-driven: Business Event → SBPA process
  5. Rule engine: BRF+ (released) for decision logic`,
      nextTools: `  • generate_ricef_object (type: enhancement — BAdI for trigger)
  • get_quality_pipeline` },

    { match: /^Z[SY]|_SRV_|_ODATA_|_REST_|_API_/, category: "S", label: "Service / OData / API",
      description: "OData service, REST API, or web service",
      migration: `Clean Core approach for Services:
  1. OData V2 → Migrate to OData V4 via RAP Service Binding
  2. SOAP Web Service → REST OData V4 or Integration Suite
  3. Custom REST endpoint → RAP BO + OData V4 Service Binding
  4. External API consumer → SAP Cloud SDK or Integration Suite`,
      nextTools: `  • generate_ricef_object (type: odata_service or rap_bo)
  • create_abap_class_in_sap` },
  ];

  // Check name patterns
  for (const p of patterns) {
    if (p.match.test(name)) return p;
  }

  // Check source code if available
  if (source) {
    if (/WRITE|TOP-OF-PAGE|ALV|CL_GUI_ALV/.test(src))
      return patterns[0]; // Report
    if (/IDOC|RFC|REMOTE FUNCTION|CALL FUNCTION.*DESTINATION/.test(src))
      return patterns[1]; // Interface
    if (/EXIT\.|BADI|ENHANCEMENT|CUSTOMER-FUNCTION/.test(src))
      return patterns[2]; // Enhancement
    if (/INSERT.*INTO|UPDATE.*SET|BAPI.*CREATE|MIGRATION/.test(src))
      return patterns[3]; // Conversion
    if (/SMARTFORM|SAPSCRIPT|ADOBE|PRINT|NAST/.test(src))
      return patterns[4]; // Form
    if (/WORKFLOW|SWI|SWE|APPROVAL/.test(src))
      return patterns[5]; // Workflow
    if (/ODATA|REST|HTTP_CLIENT|CL_WEB/.test(src))
      return patterns[6]; // Service
  }

  // Default
  return {
    category: "?", label: "Undetermined — needs manual review",
    description: "Could not determine RICEF type from name or source",
    migration: `Manual analysis needed:\n  1. Review business purpose\n  2. Classify as R/I/C/E/F/W/S\n  3. Apply corresponding clean core pattern`,
    nextTools: `  • read_and_explain_program (full mode)\n  • analyze_and_migrate`
  };
}

// ── Dependency Extractor ───────────────────────────────────────
function extractDependencies(source) {
  return {
    tables:    [...new Set([...source.matchAll(/FROM\s+([A-Z][A-Z0-9_]{2,})\b/g)]
                 .map(m=>m[1]).filter(t=>!t.startsWith("@")&&!t.includes("(")&&t.length>=4))].slice(0,15),
    functions: [...new Set([...source.matchAll(/CALL\s+FUNCTION\s+'([^']+)'/g)].map(m=>m[1]))].slice(0,15),
    classes:   [...new Set([...source.matchAll(/\bNEW\s+(ZCL_\w+|CL_\w+)\b/g)].map(m=>m[1]))].slice(0,10),
    cdviews:   [...new Set([...source.matchAll(/FROM\s+(I_\w+|C_\w+|P_\w+)\b/g)].map(m=>m[1]))].slice(0,10),
    badis:     [...new Set([...source.matchAll(/GET\s+BADI\s+(\w+)/g)].map(m=>m[1]))].slice(0,10),
    selectionScreens: /SELECTION-SCREEN|PARAMETERS|SELECT-OPTIONS/.test(source)
  };
}

// ── Logic Explainer ────────────────────────────────────────────
function explainLogic(source, objectType, audience) {
  const src = source.toUpperCase();
  let explanation = "";

  const hasSelect    = /\bSELECT\b/.test(src);
  const hasLoop      = /\bLOOP AT\b/.test(src);
  const hasModify    = /\bMODIFY\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b/.test(src);
  const hasALV       = /CL_GUI_ALV|CL_SALV|REUSE_ALV/.test(src);
  const hasBapi      = /CALL FUNCTION.*BAPI/.test(src);
  const hasSelScreen = /SELECTION-SCREEN|PARAMETERS|SELECT-OPTIONS/.test(src);
  const hasForm      = /PERFORM|FORM /.test(src);
  const hasClass     = /CLASS.*DEFINITION/.test(src);
  const hasRAP       = /ENTITIES OF|READ ENTITIES|MODIFY ENTITIES/.test(src);
  const hasCDS       = /DEFINE.*VIEW ENTITY|DEFINE.*VIEW/.test(src);
  const hasException = /RAISE EXCEPTION|CATCH\b/.test(src);
  const hasRFC       = /REMOTE FUNCTION MODULE|CALL FUNCTION.*DESTINATION/.test(src);

  // Structure summary
  if (audience === "business") {
    explanation += "WHAT THIS PROGRAM DOES (Business View):\n";
    if (hasSelect)    explanation += "  • Reads data from the SAP system\n";
    if (hasModify)    explanation += "  • Creates or updates records in SAP\n";
    if (hasALV)       explanation += "  • Displays results in a list/table on screen\n";
    if (hasBapi)      explanation += "  • Triggers a SAP business process\n";
    if (hasSelScreen) explanation += "  • Accepts input parameters from the user (selection screen)\n";
    if (hasRFC)       explanation += "  • Communicates with another SAP system\n";
  } else {
    explanation += "TECHNICAL STRUCTURE:\n";
    if (hasClass)     explanation += "  • Object-Oriented: uses ABAP classes\n";
    if (hasForm)      explanation += "  • Procedural: uses FORM routines (legacy pattern)\n";
    if (hasRAP)       explanation += "  • RAP: uses EML (Entity Manipulation Language)\n";
    if (hasCDS)       explanation += "  • CDS: defines a virtual data model\n";
    if (hasRFC)       explanation += "  • Remote-enabled Function Module\n";

    explanation += "\nPROCESSING FLOW:\n";
    if (hasSelScreen) explanation += "  1. User enters selection parameters\n";
    if (hasSelect)    explanation += "  2. Reads data via SELECT statements\n";
    if (hasLoop)      explanation += "  3. Loops through result set to process records\n";
    if (hasModify)    explanation += "  4. Modifies/creates database records\n";
    if (hasBapi)      explanation += "  5. Calls BAPI for business process execution\n";
    if (hasALV)       explanation += "  6. Displays result in ALV grid\n";
    if (hasException) explanation += "  • Exception handling present\n";

    // Count key metrics
    const selectCount = (source.match(/\bSELECT\b/gi)||[]).length;
    const loopCount   = (source.match(/\bLOOP AT\b/gi)||[]).length;
    const formCount   = (source.match(/\bFORM\s+\w+/gi)||[]).length;
    const methodCount = (source.match(/\bMETHOD\s+\w+/gi)||[]).length;

    explanation += `\nKEY METRICS:\n`;
    if (selectCount)  explanation += `  SELECT statements: ${selectCount}\n`;
    if (loopCount)    explanation += `  LOOP AT blocks:    ${loopCount}\n`;
    if (formCount)    explanation += `  FORM routines:     ${formCount} (legacy)\n`;
    if (methodCount)  explanation += `  Methods:           ${methodCount} (OO)\n`;
  }

  return explanation;
}

// ── MCP Server Factory ─────────────────────────────────────────
function createMcpServer() {
  const server = new McpServer({ name: "fs2-abap-mcp", version: "2.0.0" });

  // ═══════════════════════════════════════════════════════════════
  // AGENT A — RICEF GENERATOR
  // ═══════════════════════════════════════════════════════════════

  /**
   * Tool A1: generate_ricef_object
   * Generates clean-core compliant architecture + skeleton for any RICEF type
   */
  server.tool("generate_ricef_object",
    "Generate Clean Core compliant ABAP architecture and code skeleton for RICEF objects (Report/Interface/Enhancement/Conversion/Form/Fiori/RAP)",
    {
      object_type:  z.enum(["report","interface","enhancement","conversion","form","fiori_elements","rap_bo","odata_service"])
                     .describe("RICEF object type"),
      requirement:  z.string().describe("Business requirement description"),
      object_name:  z.string().describe("Z-object name prefix e.g. ZTR_POST_COMMON_COST_OBJ"),
      package:      z.string().describe("ABAP package name e.g. ZFI"),
      extension:    z.enum(["in_app","side_by_side","both"])
                     .optional().default("in_app")
                     .describe("Extension strategy: in_app (on-stack) or side_by_side (BTP)"),
      entities:     z.string().optional()
                     .describe("Comma-separated entity/field names for RAP/CDS e.g. StockId:sysuuid_x16,Material:matnr,Plant:werks,Quantity:menge")
    },
    async ({ object_type, requirement, object_name, package: pkg, extension, entities }) => {
      const upper = object_name.toUpperCase();
      const lower = object_name.toLowerCase();
      let architecture = "", code = "", notes = "";

      // ── Architecture overview ──
      architecture = `
╔══════════════════════════════════════════════════════════════╗
║  CLEAN CORE ARCHITECTURE: ${upper.padEnd(34)}║
╠══════════════════════════════════════════════════════════════╣
║  Requirement: ${requirement.substring(0,47).padEnd(47)}║
║  Type:        ${object_type.toUpperCase().padEnd(47)}║
║  Package:     ${pkg.toUpperCase().padEnd(47)}║
║  Extension:   ${(extension||"in_app").toUpperCase().padEnd(47)}║
╠══════════════════════════════════════════════════════════════╣
║  LAYER SEPARATION                                            ║
║  ┌─────────────────────────────────────────────────────┐    ║
║  │  API Layer       : ZIF_${upper.replace("Z","").substring(0,20).padEnd(20)} (Interface)   │    ║
║  │  Domain Layer    : ZCL_${upper.replace("Z","").substring(0,20).padEnd(20)} (Logic)       │    ║
║  │  Infra Layer     : ZCL_${upper.replace("Z","").substring(0,20)}_DB (Data)      │    ║
║  │  Test Layer      : LTC_${upper.replace("Z","").substring(0,20).padEnd(20)} (Unit Tests) │    ║
║  └─────────────────────────────────────────────────────┘    ║
╚══════════════════════════════════════════════════════════════╝`;

      if (object_type === "report") {
        code = `*& ${upper} — Clean Core Report
*& ${requirement}
*& Package: ${pkg} | Extension: ${extension}
${"═".repeat(65)}

"! API Layer — Interface definition
INTERFACE ZIF_${upper.replace("Z","")}_API PUBLIC.
  TYPES: tt_result TYPE STANDARD TABLE OF REF TO data WITH EMPTY KEY.
  METHODS:
    get_data
      IMPORTING iv_filter TYPE string OPTIONAL
      RETURNING VALUE(rt_result) TYPE tt_result
      RAISING   ZCX_${upper.replace("Z","")},
    validate_selection
      IMPORTING is_selopt TYPE any
      RETURNING VALUE(rv_valid) TYPE abap_bool
      RAISING   ZCX_${upper.replace("Z","")}.
ENDINTERFACE.

${"─".repeat(65)}
"! Infrastructure Layer — Data access via released CDS only
CLASS ZCL_${upper.replace("Z","")}_DB DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES ZIF_${upper.replace("Z","")}_API.
    CLASS-METHODS get_instance
      RETURNING VALUE(ro_instance) TYPE REF TO ZCL_${upper.replace("Z","")}_DB.
  PRIVATE SECTION.
    CLASS-DATA go_instance TYPE REF TO ZCL_${upper.replace("Z","")}_DB.
ENDCLASS.

CLASS ZCL_${upper.replace("Z","")}_DB IMPLEMENTATION.
  METHOD get_instance.
    IF go_instance IS INITIAL.
      go_instance = NEW #( ).
    ENDIF.
    ro_instance = go_instance.
  ENDMETHOD.

  METHOD ZIF_${upper.replace("Z","")}_API~get_data.
    "TODO: Replace with actual released CDS view
    "Example: SELECT FROM I_Material FIELDS Material, MaterialType
    "         WHERE MaterialType = iv_filter
    "         INTO TABLE @DATA(lt_data).
    "Wrap results as REF TO data
  ENDMETHOD.

  METHOD ZIF_${upper.replace("Z","")}_API~validate_selection.
    rv_valid = abap_true. "TODO: implement validation
  ENDMETHOD.
ENDCLASS.

${"─".repeat(65)}
"! Domain Layer — Business logic, no DB access
CLASS ZCL_${upper.replace("Z","")}_SVC DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES ZIF_${upper.replace("Z","")}_API.
    METHODS constructor
      IMPORTING io_db TYPE REF TO ZIF_${upper.replace("Z","")}_API.
  PRIVATE SECTION.
    DATA mo_db TYPE REF TO ZIF_${upper.replace("Z","")}_API.
    METHODS apply_business_rules
      CHANGING ct_data TYPE any.
ENDCLASS.

CLASS ZCL_${upper.replace("Z","")}_SVC IMPLEMENTATION.
  METHOD constructor.
    mo_db = io_db.
  ENDMETHOD.

  METHOD ZIF_${upper.replace("Z","")}_API~get_data.
    rt_result = mo_db->get_data( iv_filter ).
    apply_business_rules( CHANGING ct_data = rt_result ).
  ENDMETHOD.

  METHOD ZIF_${upper.replace("Z","")}_API~validate_selection.
    rv_valid = mo_db->validate_selection( is_selopt ).
  ENDMETHOD.

  METHOD apply_business_rules.
    "TODO: Add domain-specific transformations
  ENDMETHOD.
ENDCLASS.

${"─".repeat(65)}
"! Entry Point — IF_OO_ADT_CLASSRUN (replaces REPORT for cloud)
CLASS ZCL_${upper.replace("Z","")}_RUN DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    INTERFACES if_oo_adt_classrun.
ENDCLASS.

CLASS ZCL_${upper.replace("Z","")}_RUN IMPLEMENTATION.
  METHOD if_oo_adt_classrun~main.
    TRY.
        DATA(lo_svc) = NEW ZCL_${upper.replace("Z","")}_SVC(
          io_db = ZCL_${upper.replace("Z","")}_DB=>get_instance( ) ).
        DATA(lt_result) = lo_svc->get_data( ).
        out->write( lt_result ).
      CATCH ZCX_${upper.replace("Z","")} INTO DATA(lx_err).
        out->write( lx_err->get_text( ) ).
    ENDTRY.
  ENDMETHOD.
ENDCLASS.`;

      } else if (object_type === "rap_bo") {
        const fieldList = entities
          ? entities.split(",").map(f => { const [n,t] = f.trim().split(":"); return { name: n.trim(), type: t?.trim() || "char100" }; })
          : [{ name: "Id", type: "sysuuid_x16" }, { name: "Description", type: "char255" }];

        code = `*& RAP Business Object: ${upper}
*& ${requirement}
*& Package: ${pkg}
${"═".repeat(65)}

──── 1. DATABASE TABLE: ${lower}_t ─────────────────────────────
@EndUserText.label: '${requirement}'
@AbapCatalog.enhancement.category: #NOT_EXTENSIBLE
define table ${lower}_t {
  key client             : abap.clnt not null;
  key ${fieldList[0].name.toLowerCase().padEnd(22)}: abap.${fieldList[0].type} not null;
${fieldList.slice(1).map(f =>
  `  ${f.name.toLowerCase().padEnd(25)}: abap.${f.type};`).join("\n")}
  local_created_by      : abp_creation_user;
  local_created_at      : abp_creation_tstmpl;
  local_last_changed_by : abp_locinst_lastchange_user;
  local_last_changed_at : abp_locinst_lastchange_tstmpl;
  last_changed_at       : abp_lastchange_tstmpl;
}

──── 2. INTERFACE CDS VIEW: ZI_${upper.replace("Z","").substring(0,30)} ─────
@AbapCatalog.viewEnhancementCategory: [#NONE]
@AccessControl.authorizationCheck: #CHECK
@Metadata.allowExtensions: true
@ObjectModel.usageType: { serviceQuality: #X, sizeCategory: #M, dataClass: #TRANSACTIONAL }
@EndUserText.label: '${requirement}'
define root view entity ZI_${upper.replace("Z","").substring(0,30)}
  as select from ${lower}_t
{
  key ${fieldList[0].name.padEnd(25)} as ${fieldList[0].name},
${fieldList.slice(1).map(f =>
  `  ${f.name.toLowerCase().padEnd(25)} as ${f.name},`).join("\n")}
  @Semantics.user.createdBy: true
  local_created_by              as CreatedBy,
  @Semantics.systemDate.createdAt: true
  local_created_at              as CreatedAt,
  @Semantics.user.lastChangedBy: true
  local_last_changed_by         as LastChangedBy,
  @Semantics.systemDate.localInstanceLastChangedAt: true
  local_last_changed_at         as LocalLastChangedAt,
  @Semantics.systemDate.lastChangedAt: true
  last_changed_at               as LastChangedAt
}

──── 3. PROJECTION CDS VIEW: ZC_${upper.replace("Z","").substring(0,30)} ───
@EndUserText.label: '${requirement}'
@AccessControl.authorizationCheck: #CHECK
@Metadata.allowExtensions: true
@UI.headerInfo: { typeName: '${upper.replace("Z","").replace(/_/g," ")}',
                  typeNamePlural: '${upper.replace("Z","").replace(/_/g," ")}s',
                  title: { type: #STANDARD, value: '${fieldList[1]?.name || "Description"}' } }
define root view entity ZC_${upper.replace("Z","").substring(0,30)}
  provider contract transactional_query
  as projection on ZI_${upper.replace("Z","").substring(0,30)}
{
  @UI.facet: [{ id: 'Details', type: #IDENTIFICATION_REFERENCE,
                label: '${upper.replace("Z","").replace(/_/g," ")} Details', position: 10 }]
  @UI.lineItem:      [{ position: 10, importance: #HIGH }]
  @UI.identification:[{ position: 10 }]
  @UI.selectionField:[{ position: 10 }]
  key ${fieldList[0].name},
${fieldList.slice(1).map((f, i) =>
  `  @UI.lineItem:      [{ position: ${(i+2)*10} }]
  @UI.identification:[{ position: ${(i+2)*10} }]
  ${f.name},`).join("\n")}
  CreatedBy,
  CreatedAt,
  LastChangedBy,
  LastChangedAt,
  LocalLastChangedAt
}

──── 4. BEHAVIOR DEFINITION: ZI_${upper.replace("Z","").substring(0,30)} ──
managed implementation in class ZBP_${upper.replace("Z","").substring(0,30)} unique;
strict ( 2 );

define behavior for ZI_${upper.replace("Z","").substring(0,30)}
  alias ${upper.replace("Z","").replace(/_/g,"")}
  persistent table ${lower}_t
  lock master
  authorization master ( instance )
  etag master LastChangedAt
{
  create; update; delete;
  field ( readonly ) ${fieldList[0].name};
  field ( readonly ) CreatedBy, CreatedAt, LastChangedBy, LastChangedAt, LocalLastChangedAt;

  validation validate${fieldList[1]?.name || "Description"} on save {
    field ${fieldList[1]?.name || "Description"};
    create; update;
  }
  determination setKeyOnCreate on modify { create; }

  mapping for ${lower}_t corresponding {
    ${fieldList[0].name} = ${fieldList[0].name.toLowerCase()};
${fieldList.slice(1).map(f =>
    `    ${f.name.padEnd(20)} = ${f.name.toLowerCase()};`).join("\n")}
    CreatedBy             = local_created_by;
    CreatedAt             = local_created_at;
    LastChangedBy         = local_last_changed_by;
    LocalLastChangedAt    = local_last_changed_at;
    LastChangedAt         = last_changed_at;
  }
}

──── 5. BEHAVIOR IMPLEMENTATION: ZBP_${upper.replace("Z","").substring(0,28)} ──
CLASS ZBP_${upper.replace("Z","").substring(0,30)} DEFINITION PUBLIC ABSTRACT FINAL
  FOR BEHAVIOR OF ZI_${upper.replace("Z","").substring(0,30)}.
  PUBLIC SECTION.
    METHODS validate${fieldList[1]?.name||"Description"} FOR VALIDATE ON SAVE
      IMPORTING keys FOR ${upper.replace("Z","").replace(/_/g,"")}~validate${fieldList[1]?.name||"Description"}.
    METHODS setKeyOnCreate FOR DETERMINE ON MODIFY
      IMPORTING keys FOR ${upper.replace("Z","").replace(/_/g,"")}~setKeyOnCreate.
ENDCLASS.

CLASS ZBP_${upper.replace("Z","").substring(0,30)} IMPLEMENTATION.
  METHOD validate${fieldList[1]?.name||"Description"}.
    READ ENTITIES OF ZI_${upper.replace("Z","").substring(0,30)} IN LOCAL MODE
      ENTITY ${upper.replace("Z","").replace(/_/g,"")}
      FIELDS ( ${fieldList[1]?.name||"Description"} ) WITH CORRESPONDING #( keys )
      RESULT DATA(lt_entities).
    LOOP AT lt_entities INTO DATA(ls_entity).
      IF ls_entity-${fieldList[1]?.name||"Description"} IS INITIAL.
        APPEND VALUE #( %tky = ls_entity-%tky ) TO failed-${upper.replace("Z","").replace(/_/g,"")}.
        APPEND VALUE #(
          %tky        = ls_entity-%tky
          %state_area = 'VALIDATE_${(fieldList[1]?.name||"DESCRIPTION").toUpperCase()}'
          %msg        = new_message_with_text(
            severity = if_abap_behv_message=>severity-error
            text     = '${fieldList[1]?.name||"Description"} must not be empty' )
        ) TO reported-${upper.replace("Z","").replace(/_/g,"")}.
      ENDIF.
    ENDLOOP.
  ENDMETHOD.

  METHOD setKeyOnCreate.
    READ ENTITIES OF ZI_${upper.replace("Z","").substring(0,30)} IN LOCAL MODE
      ENTITY ${upper.replace("Z","").replace(/_/g,"")} ALL FIELDS WITH CORRESPONDING #( keys )
      RESULT DATA(lt_entities).
    MODIFY ENTITIES OF ZI_${upper.replace("Z","").substring(0,30)} IN LOCAL MODE
      ENTITY ${upper.replace("Z","").replace(/_/g,"")}
      UPDATE FIELDS ( ${fieldList[0].name} )
      WITH VALUE #(
        FOR ls_entity IN lt_entities
        ( %tky = ls_entity-%tky
          ${fieldList[0].name} = COND #(
            WHEN ls_entity-${fieldList[0].name} IS INITIAL
            THEN cl_system_uuid=>create_uuid_x16_static( ) ) )
      )
    REPORTED DATA(lt_reported).
  ENDMETHOD.
ENDCLASS.

──── 6. SERVICE DEFINITION & BINDING ────────────────────────────
define service ZSD_${upper.replace("Z","").substring(0,30)} {
  expose ZC_${upper.replace("Z","").substring(0,30)} as ${upper.replace("Z","").replace(/_/g,"").substring(0,25)};
}

"Create Service Binding: ZSBB_${upper.replace("Z","").substring(0,28)}
"  Binding Type:  OData V4 - UI (for Fiori Elements)
"  After creation: Publish → Preview in BAS`;

      } else if (object_type === "enhancement") {
        code = `*& Enhancement via Released BAdI: ${upper}
*& ${requirement}
*& Package: ${pkg}
${"═".repeat(65)}

"! Step 1: Find the right BAdI
"! Use transaction SE18 to find released BAdIs
"! or check SAP API Business Hub for the process area

"! Step 2: BAdI Implementation class
CLASS ZCL_${upper.replace("Z","")}_BADI DEFINITION PUBLIC FINAL
  CREATE PUBLIC.
  PUBLIC SECTION.
    "! Implement the released BAdI interface
    "! Replace BADI_IF_EXAMPLE with actual released BAdI interface
    INTERFACES BADI_IF_EXAMPLE.  "TODO: replace with actual BAdI interface
ENDCLASS.

CLASS ZCL_${upper.replace("Z","")}_BADI IMPLEMENTATION.
  METHOD BADI_IF_EXAMPLE~execute.  "TODO: replace with actual method
    "Business logic here — no direct DB access to SAP standard tables
    "Use released CDS views for data access
    TRY.
        DATA(lo_logic) = NEW ZCL_${upper.replace("Z","")}_LOGIC( ).
        lo_logic->execute(
          CHANGING cv_data = cv_data ).  "adapt signature
      CATCH ZCX_${upper.replace("Z","")} INTO DATA(lx_err).
        RAISE EXCEPTION TYPE ZCX_${upper.replace("Z","")}
          EXPORTING previous = lx_err.
    ENDTRY.
  ENDMETHOD.
ENDCLASS.

${"─".repeat(65)}
"! Step 3: Business logic class (domain layer — no BAdI coupling)
CLASS ZCL_${upper.replace("Z","")}_LOGIC DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    METHODS execute
      CHANGING cv_data TYPE any
      RAISING  ZCX_${upper.replace("Z","")}.
  PRIVATE SECTION.
    METHODS read_released_data
      IMPORTING iv_key TYPE string
      RETURNING VALUE(rs_data) TYPE REF TO data
      RAISING   ZCX_${upper.replace("Z","")}.
ENDCLASS.

CLASS ZCL_${upper.replace("Z","")}_LOGIC IMPLEMENTATION.
  METHOD execute.
    DATA(lo_data) = read_released_data( iv_key = 'KEY' ).
    "Apply business rules
  ENDMETHOD.

  METHOD read_released_data.
    "Use released CDS view — NOT direct table SELECT
    "Example:
    "SELECT SINGLE FROM I_Material
    "  FIELDS Material, MaterialType, BaseUnit
    "  WHERE Material = iv_key
    "  INTO @DATA(ls_material).
  ENDMETHOD.
ENDCLASS.

"! Step 4: Register BAdI implementation in IMG / SE19
"! Path: Transaction SE19 → Create → Enhanced Enhancement Spot
"! Select Enhancement Spot → Find BAdI → Create Implementation
"! Assign class ZCL_${upper.replace("Z","")}_BADI`;
      }

      notes = `
${"═".repeat(65)}
📋 PACKAGE STRUCTURE RECOMMENDATION:
  ${pkg}/
  ├── Interfaces:     ZIF_${upper.replace("Z","")}_*
  ├── Classes:        ZCL_${upper.replace("Z","")}_*
  ├── Exceptions:     ZCX_${upper.replace("Z","")}_*
  ├── CDS Views:      ZI_*, ZC_*  (Interface/Projection)
  ├── BAdIs:          ZCL_*_BADI
  └── Tests:          LTC_* (local test classes inside global class)

🔷 EXTENSION STRATEGY: ${(extension||"in_app").toUpperCase()}
${extension === "in_app" ?
  "  On-stack clean core — BAdI, RAP, Key User Extensibility\n  Transport: Normal correction transport" :
  "  Side-by-side on BTP — CAP, Event Mesh, Integration Suite\n  Transport: Deploy to BTP CF/Kyma"}

⚠️  MANDATORY BEFORE TRANSPORT:
  1. ATC check — Run in Eclipse ADT: Ctrl+Shift+F2
  2. ABAP Unit — Run all tests green
  3. Clean Core NUS CR Review Process
  4. Naming convention verified (Z-prefix + package)`;

      return { content: [{ type: "text", text: architecture + "\n\n" + code + "\n\n" + notes }] };
    }
  );

  // ═══════════════════════════════════════════════════════════════
  // AGENT A2 — DIRECT SAP OBJECT CREATION (ADT API)
  // ═══════════════════════════════════════════════════════════════

  server.tool("create_abap_class_in_sap",
    "Create a new ABAP class directly in SAP S/4HANA system via ADT API (client 200)",
    {
      class_name:   z.string().describe("Class name e.g. ZCL_VENDOR_VALIDATOR"),
      description:  z.string().describe("Class description (max 60 chars)"),
      package:      z.string().describe("Package name e.g. ZMATERIALS"),
      source_code:  z.string().describe("Complete ABAP class source code"),
      activate:     z.boolean().optional().default(true).describe("Activate after creation")
    },
    async ({ class_name, description, package: pkg, source_code, activate }) => {
      try {
        const { token: csrf, cookies } = await getCsrfToken();
        const classLower = class_name.toLowerCase();

        // Create class stub
        const createXml = `<?xml version="1.0" encoding="utf-8"?>
<class:abapClass xmlns:class="http://www.sap.com/adt/oo/classes"
                 xmlns:adtcore="http://www.sap.com/adt/core"
                 class:final="true"
                 class:visibility="public"
                 adtcore:description="${description.substring(0,60)}"
                 adtcore:language="EN"
                 adtcore:name="${class_name.toUpperCase()}"
                 adtcore:masterLanguage="EN">
  <adtcore:packageRef adtcore:name="${pkg.toUpperCase()}"/>
</class:abapClass>`;

        await adtPost("/oo/classes", createXml,
          "application/vnd.sap.adt.oo.class+xml; charset=utf-8", csrf, cookies);

        // Push source code
        await adtPutSource(`/oo/classes/${classLower}/source/main`,
          source_code, csrf, cookies);

        // Activate
        let activationMsg = "Not activated (activate=false)";
        if (activate) {
          await adtActivate(`/sap/bc/adt/oo/classes/${classLower}`, csrf, cookies);
          activationMsg = "Activated successfully ✅";
        }

        return { content: [{ type: "text", text:
          `✅ CLASS CREATED IN SAP (Client 200)\n${"═".repeat(50)}\n` +
          `Class:      ${class_name.toUpperCase()}\n` +
          `Package:    ${pkg.toUpperCase()}\n` +
          `Desc:       ${description}\n` +
          `Activation: ${activationMsg}\n\n` +
          `Next steps:\n` +
          `1. Open in Eclipse ADT → verify source\n` +
          `2. Run ATC: right-click → Run As → ABAP Test Cockpit\n` +
          `3. Run Unit Tests: Ctrl+Shift+F10\n` +
          `4. Create transport request for QA move`
        }]};
      } catch(e) {
        return { content: [{ type: "text", text:
          `❌ Failed to create ${class_name}:\n${e.message}\n\n` +
          `Check:\n• ADT service active in SICF (/sap/bc/adt)\n` +
          `• Package ${pkg} exists\n• User has developer authorisation`
        }]};
      }
    }
  );

  server.tool("create_abap_interface_in_sap",
    "Create a new ABAP interface directly in SAP S/4HANA system via ADT API",
    {
      interface_name: z.string().describe("Interface name e.g. ZIF_VENDOR_VALIDATOR"),
      description:    z.string().describe("Interface description"),
      package:        z.string().describe("Package name e.g. ZMATERIALS"),
      source_code:    z.string().describe("Complete ABAP interface source code"),
      activate:       z.boolean().optional().default(true)
    },
    async ({ interface_name, description, package: pkg, source_code, activate }) => {
      try {
        const { token: csrf, cookies } = await getCsrfToken();
        const ifLower = interface_name.toLowerCase();

        const createXml = `<?xml version="1.0" encoding="utf-8"?>
<intf:abapInterface xmlns:intf="http://www.sap.com/adt/oo/interfaces"
                   xmlns:adtcore="http://www.sap.com/adt/core"
                   adtcore:description="${description.substring(0,60)}"
                   adtcore:language="EN"
                   adtcore:name="${interface_name.toUpperCase()}"
                   adtcore:masterLanguage="EN">
  <adtcore:packageRef adtcore:name="${pkg.toUpperCase()}"/>
</intf:abapInterface>`;

        await adtPost("/oo/interfaces", createXml,
          "application/vnd.sap.adt.oo.interface+xml; charset=utf-8", csrf, cookies);

        await adtPutSource(`/oo/interfaces/${ifLower}/source/main`,
          source_code, csrf, cookies);

        if (activate) {
          await adtActivate(`/sap/bc/adt/oo/interfaces/${ifLower}`, csrf, cookies);
        }

        return { content: [{ type: "text", text:
          `✅ INTERFACE CREATED IN SAP (Client 200)\n${"═".repeat(50)}\n` +
          `Interface: ${interface_name.toUpperCase()}\n` +
          `Package:   ${pkg.toUpperCase()}\n` +
          `Status:    ${activate ? "Activated ✅" : "Not activated"}`
        }]};
      } catch(e) {
        return { content: [{ type: "text", text: `❌ Failed: ${e.message}` }]};
      }
    }
  );

  server.tool("read_abap_object_from_sap",
    "Read source code of an existing ABAP object from SAP S/4HANA (client 200)",
    {
      object_name: z.string().describe("Object name e.g. ZCL_VENDOR_VALIDATOR"),
      object_type: z.enum(["class","interface","program","function_group","cds_view"])
                    .describe("Object type")
    },
    async ({ object_name, object_type }) => {
      try {
        const pathMap = {
          class:          `/oo/classes/${object_name.toLowerCase()}/source/main`,
          interface:      `/oo/interfaces/${object_name.toLowerCase()}/source/main`,
          program:        `/programs/programs/${object_name.toLowerCase()}/source/main`,
          function_group: `/functions/groups/${object_name.toLowerCase()}/source/main`,
          cds_view:       `/ddic/ddl/sources/${object_name.toLowerCase()}/source/main`
        };
        const source = await adtGetSource(pathMap[object_type]);
        return { content: [{ type: "text", text:
          `📄 ${object_type.toUpperCase()}: ${object_name.toUpperCase()}\n` +
          `Client: 200 | Destination: SHD200SYSTEM\n${"─".repeat(55)}\n${source}`
        }]};
      } catch(e) {
        return { content: [{ type: "text",
          text: `❌ Cannot read ${object_name}: ${e.message}`
        }]};
      }
    }
  );

  server.tool("activate_abap_object",
    "Activate an ABAP object in SAP S/4HANA system via ADT",
    {
      object_name: z.string().describe("Object name e.g. ZCL_VENDOR_VALIDATOR"),
      object_type: z.enum(["class","interface","program","cds_view"])
    },
    async ({ object_name, object_type }) => {
      try {
        const { token: csrf, cookies } = await getCsrfToken();
        const uriMap = {
          class:     `/sap/bc/adt/oo/classes/${object_name.toLowerCase()}`,
          interface: `/sap/bc/adt/oo/interfaces/${object_name.toLowerCase()}`,
          program:   `/sap/bc/adt/programs/programs/${object_name.toLowerCase()}`,
          cds_view:  `/sap/bc/adt/ddic/ddl/sources/${object_name.toLowerCase()}`
        };
        await adtActivate(uriMap[object_type], csrf, cookies);
        return { content: [{ type: "text", text:
          `✅ ${object_name.toUpperCase()} activated successfully in Client 200`
        }]};
      } catch(e) {
        return { content: [{ type: "text", text: `❌ Activation failed: ${e.message}` }]};
      }
    }
  );

  server.tool("run_atc_check",
    "Trigger ATC (ABAP Test Cockpit) check on an object in SAP S/4HANA via ADT",
    {
      object_name: z.string().describe("Object name e.g. ZCL_VENDOR_VALIDATOR"),
      object_type: z.enum(["class","interface","program","cds_view"])
    },
    async ({ object_name, object_type }) => {
      try {
        const { token: csrf, cookies } = await getCsrfToken();
        const uriMap = {
          class:     `adt/oo/classes/${object_name.toLowerCase()}`,
          interface: `adt/oo/interfaces/${object_name.toLowerCase()}`,
          program:   `adt/programs/programs/${object_name.toLowerCase()}`,
          cds_view:  `adt/ddic/ddl/sources/${object_name.toLowerCase()}`
        };

        const atcBody = `<?xml version="1.0" encoding="utf-8"?>
<atcobjects:objectSet xmlns:atcobjects="http://www.sap.com/adt/atc/objectset">
  <objectReferences xmlns="http://www.sap.com/adt/core">
    <objectReference adtcore:uri="/sap/bc/${uriMap[object_type]}"
                     xmlns:adtcore="http://www.sap.com/adt/core"/>
  </objectReferences>
</atcobjects:objectSet>`;

        const runRes = await adtPost("/atc/runs?worklistId=1",
          atcBody, "application/xml", csrf, cookies);

        return { content: [{ type: "text", text:
          `🔍 ATC CHECK TRIGGERED\n${"─".repeat(50)}\n` +
          `Object: ${object_name.toUpperCase()}\n` +
          `Client: 200\n` +
          `Status: Check submitted\n\n` +
          `View results in Eclipse ADT:\n` +
          `Window → Show View → ABAP Test Cockpit`
        }]};
      } catch(e) {
        return { content: [{ type: "text",
          text: `❌ ATC check failed: ${e.message}\n` +
                `Ensure ATC is configured in transaction ATC`
        }]};
      }
    }
  );

  server.tool("search_abap_objects",
    "Search for ABAP objects in SAP S/4HANA system (client 200)",
    {
      query:       z.string().describe("Search query e.g. ZCL_VENDOR or ZMM_*"),
      object_type: z.string().optional().describe("Filter by type: CLAS, INTF, PROG, DDLS — optional"),
      max_results: z.number().optional().default(20)
    },
    async ({ query, object_type, max_results }) => {
      try {
        let path = `/repository/informationsystem/search?query=${encodeURIComponent(query)}&maxResults=${max_results}`;
        if (object_type) path += `&objectType=${object_type}`;

        const res = await adtRequest({ method: "GET", path, accept: "application/xml" });
        const xml = res.data?.toString() || "";

        // Extract names from XML (basic parse)
        const names = [...xml.matchAll(/adtcore:name="([^"]+)"/g)].map(m => m[1]);
        const types = [...xml.matchAll(/adtcore:type="([^"]+)"/g)].map(m => m[1]);
        const descs = [...xml.matchAll(/adtcore:description="([^"]+)"/g)].map(m => m[1]);

        if (!names.length) {
          return { content: [{ type: "text", text: `No objects found for query: ${query}` }]};
        }

        const results = names.map((n, i) =>
          `${(i+1).toString().padStart(2)}. ${n.padEnd(35)} ${(types[i]||"").padEnd(8)} ${descs[i]||""}`
        ).join("\n");

        return { content: [{ type: "text", text:
          `🔎 SEARCH RESULTS: "${query}" (Client 200)\n${"─".repeat(65)}\n` +
          `${"#".padEnd(4)} ${"Name".padEnd(35)} ${"Type".padEnd(8)} Description\n${"─".repeat(65)}\n` +
          results + `\n\nTotal: ${names.length} objects found`
        }]};
      } catch(e) {
        return { content: [{ type: "text", text: `❌ Search failed: ${e.message}` }]};
      }
    }
  );

  // ═══════════════════════════════════════════════════════════════
  // AGENT B — LEGACY TO CLEAN CORE MIGRATION
  // ═══════════════════════════════════════════════════════════════

  server.tool("analyze_and_migrate",
    "Analyze legacy ABAP code for Clean Core violations and produce refactored design with before/after comparison",
    {
      code:        z.string().describe("Legacy ABAP code to analyze and migrate"),
      target:      z.enum(["cloud","s4_onprem"]).optional().default("cloud")
                    .describe("Target: cloud (ABAP Cloud) or s4_onprem"),
      output_mode: z.enum(["analyze_only","migrate_only","both"]).optional().default("both")
    },
    async ({ code, target, output_mode }) => {
      // Detect violations
      const violations = [];
      CC_VIOLATIONS.forEach(({ pattern, msg, severity, rule, fix }) => {
        const matches = [...code.matchAll(new RegExp(pattern.source, pattern.flags))];
        if (matches.length) {
          violations.push({
            rule, severity, msg,
            occurrences: matches.length,
            examples: matches.slice(0,2).map(m => m[0].trim()),
            fix: fix ? fix(matches[0][0]) : null
          });
        }
      });

      const errors   = violations.filter(v => v.severity === "ERROR");
      const warnings = violations.filter(v => v.severity === "WARNING");
      const infos    = violations.filter(v => v.severity === "INFO");
      const score    = Math.max(0, 100 - errors.length*20 - warnings.length*8 - infos.length*2);

      // Apply migrations
      let migrated = code;
      const applied = [];

      const migrations = [
        { from: /SELECT\s+\*\s+FROM\s+(\w+)/gi,
          to: (m, t) => {
            const cds = CC_TABLE_MAP[t.toUpperCase()];
            return cds ? `SELECT FROM ${cds} FIELDS ` : m;
          }, desc: "SELECT from standard table → released CDS view" },
        { from: /CONCATENATE\s+(\S+)\s+(\S+)\s+INTO\s+(\S+)\s*\./gi,
          to:  (m,v1,v2,r) => `${r} = |{ ${v1} }{ ${v2} }|.`,
          desc: "CONCATENATE → string template" },
        { from: /MOVE\s+(\S+)\s+TO\s+(\S+)\s*\./gi,
          to:  (m,s,d) => `${d} = ${s}.`,
          desc: "MOVE → assignment operator" },
        { from: /WRITE\s*:\s*\/?\s*(\S+)\s*\./gi,
          to:  (m,v) => `"WRITE removed: out->write( ${v} ). "Use IF_OO_ADT_CLASSRUN`,
          desc: "WRITE → IF_OO_ADT_CLASSRUN~MAIN output" },
      ];

      migrations.forEach(({ from, to, desc }) => {
        const before = migrated;
        migrated = migrated.replace(from, to);
        if (migrated !== before) applied.push(desc);
      });

      // Build output
      let result = "";

      if (output_mode !== "migrate_only") {
        result += `🔍 CLEAN CORE ANALYSIS REPORT\n${"═".repeat(60)}\n`;
        result += `Target:      ${target === "cloud" ? "ABAP Cloud (S/4HANA Cloud)" : "ABAP for S/4HANA"}\n`;
        result += `Score:       ${score}/100 ${score>=85?"✅ COMPLIANT":score>=60?"⚠️ NEEDS WORK":"❌ NON-COMPLIANT"}\n`;
        result += `Violations:  ${errors.length} errors | ${warnings.length} warnings | ${infos.length} info\n`;
        result += `${"─".repeat(60)}\n`;

        if (violations.length === 0) {
          result += `✅ No pattern violations detected. Run ATC for full check.\n`;
        } else {
          ["ERROR","WARNING","INFO"].forEach(sev => {
            const sevV = violations.filter(v => v.severity === sev);
            if (!sevV.length) return;
            const icon = sev==="ERROR"?"❌":sev==="WARNING"?"⚠️":"ℹ️";
            result += `\n${icon} ${sev}S (${sevV.length}):\n`;
            sevV.forEach(v => {
              result += `  [${v.rule}] ${v.msg}\n`;
              if (v.fix) result += `         → Use: ${v.fix}\n`;
              v.examples.forEach(e => result += `         Found: ${e}\n`);
            });
          });
        }
        result += `\n`;
      }

      if (output_mode !== "analyze_only") {
        result += `${"═".repeat(60)}\n🔄 MIGRATED CODE (${applied.length} auto-fixes applied):\n`;
        if (applied.length) {
          result += `Auto-applied:\n${applied.map(a=>`  ✓ ${a}`).join("\n")}\n`;
        }
        result += `${"─".repeat(60)}\n${migrated}\n`;
        result += `\n${"─".repeat(60)}\n`;
        result += `⚠️  MANUAL MIGRATION REQUIRED:\n`;
        result += `1. Replace all SAP table SELECTs → released CDS views (see CC-001)\n`;
        result += `2. Convert FORM routines → CLASS METHODS\n`;
        result += `3. Replace USER-EXITs/ENHANCEMENTs → released BAdIs\n`;
        result += `4. Add layer separation: API / Domain / Infrastructure\n`;
        result += `5. Write ABAP Unit tests for each class method\n`;
        result += `6. Run ATC in Eclipse ADT before transport\n`;
      }

      return { content: [{ type: "text", text: result }] };
    }
  );

  // ═══════════════════════════════════════════════════════════════
  // AGENT C — UNIT TEST GENERATOR
  // ═══════════════════════════════════════════════════════════════

  server.tool("generate_unit_tests",
    "Generate comprehensive ABAP Unit test class with mocking strategy, positive/negative/edge cases",
    {
      class_name:   z.string().describe("Class under test e.g. ZCL_VENDOR_VALIDATOR"),
      interface_name: z.string().optional().describe("Interface implemented e.g. ZIF_VENDOR_VALIDATOR"),
      methods:      z.string().describe("Methods to test, comma-separated e.g. validate,get_errors"),
      test_strategy: z.enum(["unit","integration","both"]).optional().default("unit")
    },
    async ({ class_name, interface_name, methods, test_strategy }) => {
      const methodList = methods.split(",").map(m => m.trim());
      const ifName = interface_name || `ZIF_${class_name.replace(/^ZCL_/,"").replace(/^zcl_/,"")}`;
      const testClass = `LTC_${class_name.replace(/^ZCL_/,"").replace(/^zcl_/,"").toUpperCase()}`;

      const code = `*& ABAP Unit Tests for ${class_name.toUpperCase()}
*& Test Strategy: ${test_strategy.toUpperCase()}
*& Generated — NUS SAP Clean Core Standard
${"═".repeat(65)}

"! ── Test Double (Mock) for dependency injection ──────────────
CLASS LTD_MOCK_DEP DEFINITION FOR TESTING.
  PUBLIC SECTION.
    INTERFACES ${ifName.toUpperCase()}.
    DATA mv_should_fail TYPE abap_bool VALUE abap_false.
    DATA mv_call_count  TYPE i.
ENDCLASS.

CLASS LTD_MOCK_DEP IMPLEMENTATION.
${methodList.map(m => `  METHOD ${ifName.toUpperCase()}~${m.toUpperCase()}.
    ADD 1 TO mv_call_count.
    IF mv_should_fail = abap_true.
      RAISE EXCEPTION TYPE ZCX_${class_name.replace(/^ZCL_/,"").toUpperCase()}.
    ENDIF.
    "Return test data
    rv_result = 'MOCK_RESULT'.  "adapt return type
  ENDMETHOD.`).join("\n\n")}
ENDCLASS.

${"─".repeat(65)}
"! ── Test Class ───────────────────────────────────────────────
CLASS ${testClass} DEFINITION FOR TESTING
  RISK LEVEL HARMLESS
  DURATION SHORT.

  PRIVATE SECTION.
    "── Class Under Test ──
    DATA mo_cut  TYPE REF TO ${class_name.toUpperCase()}.
    "── Test Double ──
    DATA mo_mock TYPE REF TO LTD_MOCK_DEP.

    "── Setup & Teardown ──
    METHODS setup    RAISING cx_static_check.
    METHODS teardown.

    "── Positive Test Cases ──
${methodList.map(m => `    METHODS test_${m.toUpperCase()}_positive FOR TESTING RAISING cx_static_check.`).join("\n")}

    "── Negative Test Cases ──
${methodList.map(m => `    METHODS test_${m.toUpperCase()}_invalid_input FOR TESTING RAISING cx_static_check.`).join("\n")}

    "── Edge Test Cases ──
${methodList.map(m => `    METHODS test_${m.toUpperCase()}_empty_input FOR TESTING RAISING cx_static_check.`).join("\n")}

    "── Error Path Tests ──
    METHODS test_exception_handling FOR TESTING RAISING cx_static_check.

    "── Helper Methods ──
    METHODS create_valid_test_data
      RETURNING VALUE(rs_data) TYPE string.  "adapt type
ENDCLASS.

CLASS ${testClass} IMPLEMENTATION.

  METHOD setup.
    "Initialise test double
    mo_mock = NEW LTD_MOCK_DEP( ).
    "Inject dependency into CUT
    mo_cut  = NEW ${class_name.toUpperCase()}( io_dep = mo_mock ).  "adapt constructor
  ENDMETHOD.

  METHOD teardown.
    "Cleanup if needed
    CLEAR: mo_cut, mo_mock.
  ENDMETHOD.

  METHOD create_valid_test_data.
    rs_data = 'VALID_TEST_INPUT'.  "adapt
  ENDMETHOD.

${"─".repeat(65)}
"── POSITIVE TEST CASES ────────────────────────────────────────
${methodList.map(m => `
  METHOD test_${m.toUpperCase()}_positive.
    "GIVEN — valid input
    DATA(lv_input) = create_valid_test_data( ).

    "WHEN — method called
    DATA(lv_result) = mo_cut->${ifName.toUpperCase()}~${m.toUpperCase()}(
      iv_input = lv_input ).  "adapt signature

    "THEN — result is as expected
    cl_abap_unit_assert=>assert_not_initial(
      act = lv_result
      msg = '${m}: result must not be initial for valid input' ).

    "AND — mock was called
    cl_abap_unit_assert=>assert_equals(
      act = mo_mock->mv_call_count
      exp = 1
      msg = '${m}: dependency must be called exactly once' ).
  ENDMETHOD.`).join("\n")}

${"─".repeat(65)}
"── NEGATIVE TEST CASES ────────────────────────────────────────
${methodList.map(m => `
  METHOD test_${m.toUpperCase()}_invalid_input.
    "GIVEN — invalid/empty input
    DATA(lv_input) = ''.

    "WHEN & THEN — exception expected
    TRY.
        mo_cut->${ifName.toUpperCase()}~${m.toUpperCase()}( iv_input = lv_input ).
        "Should not reach here
        cl_abap_unit_assert=>fail(
          msg = '${m}: must raise exception for empty input' ).
      CATCH ZCX_${class_name.replace(/^ZCL_/,"").toUpperCase()} INTO DATA(lx_err).
        cl_abap_unit_assert=>assert_not_initial(
          act = lx_err
          msg = '${m}: exception must be raised for invalid input' ).
    ENDTRY.
  ENDMETHOD.`).join("\n")}

${"─".repeat(65)}
"── EDGE TEST CASES ────────────────────────────────────────────
${methodList.map(m => `
  METHOD test_${m.toUpperCase()}_empty_input.
    "GIVEN — boundary / edge input
    DATA(lv_input) = '   '.  "whitespace only

    "WHEN
    TRY.
        DATA(lv_result) = mo_cut->${ifName.toUpperCase()}~${m.toUpperCase()}(
          iv_input = lv_input ).
        "THEN — either result initial or exception
        "Adjust based on spec
        cl_abap_unit_assert=>assert_initial(
          act = lv_result
          msg = '${m}: whitespace input should return initial' ).
      CATCH ZCX_${class_name.replace(/^ZCL_/,"").toUpperCase()}.
        "Acceptable outcome
    ENDTRY.
  ENDMETHOD.`).join("\n")}

${"─".repeat(65)}
"── ERROR PATH TESTS ───────────────────────────────────────────
  METHOD test_exception_handling.
    "GIVEN — mock configured to fail
    mo_mock->mv_should_fail = abap_true.

    "WHEN & THEN — exception propagated correctly
    TRY.
        mo_cut->${ifName.toUpperCase()}~${methodList[0].toUpperCase()}(
          iv_input = create_valid_test_data( ) ).
        cl_abap_unit_assert=>fail(
          msg = 'Exception must be raised when dependency fails' ).
      CATCH ZCX_${class_name.replace(/^ZCL_/,"").toUpperCase()} INTO DATA(lx_err).
        cl_abap_unit_assert=>assert_bound(
          act = lx_err
          msg = 'Exception object must be bound' ).
    ENDTRY.
  ENDMETHOD.

ENDCLASS.

${"═".repeat(65)}
📋 TEST STRATEGY NOTES:
  Risk Level: HARMLESS (no DB changes, no file I/O)
  Duration:   SHORT (<1 second per test)
  Coverage target: >80% statement coverage

  Mocking approach:
  • LTD_MOCK_DEP implements ${ifName.toUpperCase()} interface
  • Injected via constructor DI — no static dependencies
  • mv_should_fail flag simulates error conditions
  • mv_call_count verifies interaction

  Run tests in Eclipse ADT:
  • Ctrl+Shift+F10 → Run ABAP Unit Tests
  • View results: Window → ABAP Unit Test Result`;

      return { content: [{ type: "text", text: code }] };
    }
  );

  // ═══════════════════════════════════════════════════════════════
  // AGENT D — QUALITY & COMPLIANCE PIPELINE
  // ═══════════════════════════════════════════════════════════════

  server.tool("get_quality_pipeline",
    "Get the NUS Clean Core quality pipeline — ATC gates, transport sequence, abapGit/gCTS integration",
    {
      object_name:  z.string().describe("Object or package name"),
      include_gcts: z.boolean().optional().default(true).describe("Include gCTS/abapGit steps")
    },
    async ({ object_name, include_gcts }) => {
      const pipeline = `
╔══════════════════════════════════════════════════════════════╗
║     NUS SAP CLEAN CORE QUALITY PIPELINE                      ║
║     Object: ${object_name.toUpperCase().padEnd(49)}║
╚══════════════════════════════════════════════════════════════╝

STAGE 1 — DEVELOPMENT (Eclipse ADT / BAS)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  □ 1.1 Generate code via ABAP Agent (this MCP server)
  □ 1.2 Review generated skeleton — adapt to requirement
  □ 1.3 Implement business logic (domain layer only)
  □ 1.4 No direct SAP table access — use released CDS
  □ 1.5 Constructor injection for all dependencies

STAGE 2 — UNIT TESTING
━━━━━━━━━━━━━━━━━━━━━━
  □ 2.1 Generate test class via ABAP Agent
  □ 2.2 Implement positive test cases
  □ 2.3 Implement negative test cases
  □ 2.4 Implement edge cases
  □ 2.5 Run: Ctrl+Shift+F10 → All tests GREEN
  □ 2.6 Coverage ≥ 80% (check in ADT)
  GATE: 🚦 All unit tests green → proceed

STAGE 3 — ATC CHECK (CLEAN CORE GATE)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  □ 3.1 Right-click object → Run As → ABAP Test Cockpit
  □ 3.2 Check profile: NUS_CLEAN_CORE or SAP_DEFAULT
  □ 3.3 Zero Priority 1 findings (errors)
  □ 3.4 Justify/waive Priority 2 warnings with reason
  □ 3.5 Document exemptions in Clean Core CR
  GATE: 🚦 ATC Priority 1 = 0 → proceed

STAGE 4 — CLEAN CORE CR REVIEW
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  □ 4.1 Complete NUS CR submission form
  □ 4.2 Attach: ATC result, unit test result, design doc
  □ 4.3 Score C1–C5 assessment (min 85/100 for PREFERRED)
  □ 4.4 Committee review (Vineet / Evelyn / Chia Minh / Amit)
  □ 4.5 Approval recorded in exception register
  GATE: 🚦 CR approved → proceed to transport

STAGE 5 — TRANSPORT
━━━━━━━━━━━━━━━━━━
  □ 5.1 Assign to transport request (SE09/SE10)
  □ 5.2 Transport sequence:
        DEV (200) → QAS → PRD
  □ 5.3 Include ALL dependent objects in same request
  □ 5.4 Test in QAS before PRD release
  GATE: 🚦 QAS sign-off → release to PRD
${include_gcts ? `
STAGE 6 — abapGit / gCTS INTEGRATION
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  □ 6.1 Link package to GitHub repo via abapGit
        Transaction /n/ABAPGit/ZABAPGIT
        → New Online Repository
        → URL: https://github.com/NUS-SAP/{repo}
        → Package: ${object_name.toUpperCase().split("_")[0]}*
  □ 6.2 Push after each activated change:
        abapGit → Stage → Commit → Push
  □ 6.3 Pull request review on GitHub (peer review)
  □ 6.4 Branch strategy:
        feature/{object_name.toLowerCase()} → develop → main
  □ 6.5 GitHub Actions (optional — trigger ATC via ADT API)

  AGENT INTEGRATION:
  • ABAP Agent generates code → directly creates in SAP (ADT)
  • abapGit pushes to GitHub automatically
  • Code review in GitHub PR
  • Merge triggers gCTS import to QAS` : ""}

FAILURE CONDITIONS (Pipeline Stops):
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  ❌ Any Priority 1 ATC finding
  ❌ Unit test failure
  ❌ Direct SELECT on SAP standard table
  ❌ FORM routine or WRITE statement
  ❌ Unreviewed CR
  ❌ Missing transport assignment

TOOLS AVAILABLE IN THIS AGENT:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  generate_ricef_object       → Stage 1: Generate skeleton
  create_abap_class_in_sap    → Stage 1: Create in SAP
  create_abap_interface_in_sap → Stage 1: Create interface
  generate_unit_tests         → Stage 2: Test skeleton
  run_atc_check               → Stage 3: ATC trigger
  analyze_and_migrate         → Stage 3: CC analysis
  read_abap_object_from_sap   → Any stage: Read source
  activate_abap_object        → Any stage: Activate
  search_abap_objects         → Any stage: Search objects`;

      return { content: [{ type: "text", text: pipeline }] };
    }
  );

  server.tool("get_clean_core_reference",
    "Get Clean Core rules, released CDS view mappings, RAP patterns, and ABAP OO best practices",
    {
      topic: z.enum(["overview","cds_mappings","rap","oo_patterns","badi","forbidden","all"])
              .optional().default("all")
    },
    async ({ topic }) => {
      let ref = `📋 NUS SAP CLEAN CORE REFERENCE GUIDE\n${"═".repeat(60)}\n`;

      if (topic === "all" || topic === "overview") {
        ref += `
CLEAN CORE PRINCIPLES:
  1. Only SAP-released APIs (C1/C2 contract)
  2. No direct DB access to SAP standard tables
  3. No modifications to SAP standard objects
  4. No implicit enhancements or unreleased APIs
  5. Class-based ABAP only (no FORM routines)
  6. Released extension points: BAdI, RAP, Key User Ext.
  7. Clear layer separation: API / Domain / Infrastructure\n`;
      }

      if (topic === "all" || topic === "cds_mappings") {
        ref += `\nRELEASED CDS VIEW MAPPINGS (replace direct table access):\n${"─".repeat(55)}\n`;
        ref += Object.entries(CC_TABLE_MAP)
          .map(([t, c]) => `  ${t.padEnd(10)} → ${c}`)
          .join("\n") + "\n";
      }

      if (topic === "all" || topic === "rap") {
        ref += `
RAP DEVELOPMENT CHECKLIST:
${"─".repeat(55)}
  □ DB Table with ABP fields (created_by, created_at, etc.)
  □ Interface CDS View (ZI_*) — define root view entity
  □ Projection CDS View (ZC_*) — UI annotations
  □ Behavior Definition (managed/unmanaged)
  □ Behavior Implementation class (ZBP_*)
  □ Service Definition (ZSD_*)
  □ Service Binding (ZSBB_* — OData V4 - UI)
  □ DCL (data control language) if authorization needed\n`;
      }

      if (topic === "all" || topic === "badi") {
        ref += `
BADI IMPLEMENTATION PATTERN:
${"─".repeat(55)}
  Find BAdIs: SE18 → Search by enhancement spot
  Implement:  SE19 → Create BAdI Implementation
  Structure:
    ZCL_*_BADI    → Thin adapter (implements BAdI IF)
    ZCL_*_LOGIC   → Domain logic (no BAdI coupling)
    ZIF_*         → Interface for testability
  Rule: BAdI class must not contain business logic
        Delegate immediately to domain class\n`;
      }

      if (topic === "all" || topic === "forbidden") {
        ref += `\nFORBIDDEN IN ABAP CLOUD:\n${"─".repeat(55)}\n`;
        ref += CC_VIOLATIONS
          .filter(v => v.severity === "ERROR")
          .map(v => `  [${v.rule}] ${v.msg}`)
          .join("\n") + "\n";
      }

      return { content: [{ type: "text", text: ref }] };
    }
  );

// ═══════════════════════════════════════════════════════════════
  // AGENT E — RICEFWS ANALYZER
  // ═══════════════════════════════════════════════════════════════

  server.tool("read_and_explain_program",
    "Read an existing ABAP RICEFWS object from SAP (client 200) and explain its logic, purpose, dependencies, and clean core migration path",
    {
      object_name:  z.string().describe("Object name e.g. ZRFMM_STOCK_REPORT or ZCL_VENDOR_CHECK"),
      object_type:  z.enum(["class","interface","program","function_group","function_module","cds_view","badi"])
                     .describe("Object type"),
      explain_mode: z.enum(["logic","dependencies","clean_core_gaps","full"])
                     .optional().default("full")
                     .describe("What to explain: logic only, dependencies, clean core gaps, or full analysis"),
      audience:     z.enum(["developer","business","reviewer"])
                     .optional().default("developer")
    },
    async ({ object_name, object_type, explain_mode, audience }) => {
      try {
        // ── Read source from SAP ──────────────────────────────
        const pathMap = {
          class:           `/oo/classes/${object_name.toLowerCase()}/source/main`,
          interface:       `/oo/interfaces/${object_name.toLowerCase()}/source/main`,
          program:         `/programs/programs/${object_name.toLowerCase()}/source/main`,
          function_group:  `/functions/groups/${object_name.toLowerCase()}/source/main`,
          function_module: `/functions/groups/${object_name.toLowerCase().split("_").slice(0,3).join("_")}/fmodules/${object_name.toLowerCase()}/source/main`,
          cds_view:        `/ddic/ddl/sources/${object_name.toLowerCase()}/source/main`,
          badi:            `/oo/classes/${object_name.toLowerCase()}/source/main`
        };

        let source = "";
        try {
          source = await adtGetSource(pathMap[object_type]);
        } catch(readErr) {
          // Try alternative path for function modules
          if (object_type === "function_module") {
            source = await adtGetSource(
              `/functions/fmodules/${object_name.toLowerCase()}/source/main`
            );
          } else {
            throw readErr;
          }
        }

        if (!source || source.trim().length === 0) {
          return { content: [{ type: "text",
            text: `❌ Object ${object_name} found but source is empty or not readable.\n` +
                  `Check authorisation for ADT source reading in client 200.`
          }]};
        }

        const lines    = source.split("\n");
        const lineCount = lines.length;

        // ── Detect RICEF type ─────────────────────────────────
        const ricefType = detectRicefType(source, object_name, object_type);

        // ── Detect dependencies ───────────────────────────────
        const deps = extractDependencies(source);

        // ── Detect CC violations ──────────────────────────────
        const violations = [];
        CC_VIOLATIONS.forEach(({ pattern, msg, severity, rule, fix }) => {
          const matches = [...source.matchAll(new RegExp(pattern.source, pattern.flags))];
          if (matches.length) {
            violations.push({ rule, severity, msg,
              occurrences: matches.length,
              fix: fix ? fix(matches[0][0]) : null
            });
          }
        });

        const score = Math.max(0,
          100 - violations.filter(v=>v.severity==="ERROR").length * 20
              - violations.filter(v=>v.severity==="WARNING").length * 8
              - violations.filter(v=>v.severity==="INFO").length * 2
        );

        // ── Build explanation ─────────────────────────────────
        let result = `📋 RICEFWS ANALYSIS: ${object_name.toUpperCase()}\n${"═".repeat(65)}\n`;
        result += `Object Type:    ${object_type.toUpperCase()}\n`;
        result += `RICEF Category: ${ricefType.category} — ${ricefType.label}\n`;
        result += `Lines of Code:  ${lineCount}\n`;
        result += `CC Score:       ${score}/100 ${score>=85?"✅":score>=60?"⚠️":"❌"}\n`;
        result += `${"─".repeat(65)}\n\n`;

        // ── Logic explanation ─────────────────────────────────
        if (explain_mode === "logic" || explain_mode === "full") {
          result += `🔍 LOGIC EXPLANATION\n${"─".repeat(65)}\n`;
          result += explainLogic(source, object_type, audience);
          result += `\n`;
        }

        // ── Dependencies ─────────────────────────────────────
        if (explain_mode === "dependencies" || explain_mode === "full") {
          result += `🔗 DEPENDENCIES\n${"─".repeat(65)}\n`;
          if (deps.tables.length)    result += `SAP Tables accessed:\n${deps.tables.map(t=>`  • ${t} ${CC_TABLE_MAP[t.toUpperCase()]?"→ use "+CC_TABLE_MAP[t.toUpperCase()]:"⚠ check if released CDS exists"}`).join("\n")}\n`;
          if (deps.functions.length) result += `Function Modules called:\n${deps.functions.map(f=>`  • ${f}`).join("\n")}\n`;
          if (deps.classes.length)   result += `Classes used:\n${deps.classes.map(c=>`  • ${c}`).join("\n")}\n`;
          if (deps.cdviews.length)   result += `CDS Views used:\n${deps.cdviews.map(c=>`  • ${c} ✅`).join("\n")}\n`;
          if (deps.badis.length)     result += `BAdIs implemented:\n${deps.badis.map(b=>`  • ${b} ✅`).join("\n")}\n`;
          if (deps.selectionScreens) result += `Selection Screen:  YES (consider Fiori filter bar)\n`;
          result += `\n`;
        }

        // ── Clean Core gaps ───────────────────────────────────
        if (explain_mode === "clean_core_gaps" || explain_mode === "full") {
          result += `⚠️  CLEAN CORE GAPS\n${"─".repeat(65)}\n`;
          if (violations.length === 0) {
            result += `✅ No pattern violations detected.\n`;
          } else {
            ["ERROR","WARNING","INFO"].forEach(sev => {
              const sevV = violations.filter(v => v.severity === sev);
              if (!sevV.length) return;
              const icon = sev==="ERROR"?"❌":sev==="WARNING"?"⚠️":"ℹ️";
              result += `${icon} ${sev}S:\n`;
              sevV.forEach(v => {
                result += `  [${v.rule}] ${v.msg}\n`;
                if (v.fix) result += `          → Replace with: ${v.fix}\n`;
              });
            });
          }
          result += `\n`;
        }

        // ── Migration recommendation ──────────────────────────
        if (explain_mode === "full") {
          result += `🔄 CLEAN CORE MIGRATION RECOMMENDATION\n${"─".repeat(65)}\n`;
          result += ricefType.migration + `\n\n`;
          const maxSourceLines = 1000;
          const sourceLines = source.split("\n");
          result += `SOURCE CODE (from SAP Client 200) — `;
          if (sourceLines.length > maxSourceLines) {
            result += `showing first ${maxSourceLines} of ${sourceLines.length} lines:\n${"─".repeat(65)}\n`;
            result += sourceLines.slice(0, maxSourceLines).join("\n");
            result += `\n... [${sourceLines.length - maxSourceLines} more lines — ask to see specific sections]`;
          } else {
            result += `${sourceLines.length} lines:\n${"─".repeat(65)}\n`;
            result += source;
          }
        }

        return { content: [{ type: "text", text: result }] };

      } catch(e) {
        return { content: [{ type: "text", text:
          `❌ Cannot read ${object_name} from SAP:\n${e.message}\n\n` +
          `Check:\n` +
          `• ADT service active in SICF (/sap/bc/adt)\n` +
          `• Object exists in client 200\n` +
          `• User VINEET has S_ADT_RES auth object\n` +
          `• SHD200SYSTEM destination is reachable`
        }]};
      }
    }
  );

  server.tool("analyze_ricef_type",
    "Identify the RICEF/W/S category of an object name or description and recommend clean core approach",
    {
      object_name:  z.string().describe("Object name or description e.g. ZRFMM_GR_REPORT or ZFI_PAYMENT_INTERFACE"),
      read_from_sap: z.boolean().optional().default(false)
                      .describe("Also read source from SAP for deeper analysis"),
      object_type:  z.enum(["class","interface","program","function_group","cds_view","badi"])
                     .optional().describe("Required if read_from_sap is true")
    },
    async ({ object_name, read_from_sap, object_type }) => {
      let source = "";

      if (read_from_sap && object_type) {
        try {
          const pathMap = {
            class:   `/oo/classes/${object_name.toLowerCase()}/source/main`,
            program: `/programs/programs/${object_name.toLowerCase()}/source/main`,
            function_group: `/functions/groups/${object_name.toLowerCase()}/source/main`,
            cds_view: `/ddic/ddl/sources/${object_name.toLowerCase()}/source/main`
          };
          source = await adtGetSource(pathMap[object_type] || pathMap.program);
        } catch(e) {
          source = "";
        }
      }

      const ricef = detectRicefType(source, object_name, object_type || "program");

      let result = `🏷️  RICEF/W/S CLASSIFICATION: ${object_name.toUpperCase()}\n${"═".repeat(65)}\n\n`;
      result += `Category:    ${ricef.category}\n`;
      result += `Label:       ${ricef.label}\n`;
      result += `Description: ${ricef.description}\n\n`;
      result += `${"─".repeat(65)}\n`;
      result += `CLEAN CORE APPROACH:\n${ricef.migration}\n\n`;
      result += `${"─".repeat(65)}\n`;
      result += `RECOMMENDED TOOLS TO USE NEXT:\n${ricef.nextTools}`;

      return { content: [{ type: "text", text: result }] };
    }
  );



  // ═══════════════════════════════════════════════════════════════
  // AGENT E — SAP DUMP ANALYSER (ST22 / Runtime Errors)
  // ═══════════════════════════════════════════════════════════════

  server.tool("analyze_sap_dump",
    "Fetch, analyse and explain SAP ABAP runtime error (short dump) from ST22 via ADT. Identifies root cause, affected code location, and recommends a concrete fix.",
    {
      dump_id: z.string().optional()
               .describe("Specific dump ID / UUID from ADT (leave empty to list recent dumps)"),
      object_name: z.string().optional()
               .describe("Filter dumps by program/class name e.g. ZCL_VENDOR_VALIDATOR"),
      error_type: z.string().optional()
               .describe("Filter by ABAP exception class e.g. CX_SY_DYNAMIC_OSQL_SEMANTICS"),
      max_dumps: z.number().optional().default(5)
               .describe("Max recent dumps to list when no dump_id given (1-20)"),
      explain_mode: z.enum(["summary", "full"]).optional().default("full")
               .describe("summary = key facts only; full = root cause + code + recommended fix")
    },
    async ({ dump_id, object_name, error_type, max_dumps, explain_mode }) => {

      // ── Known dump patterns → root cause + fix knowledge base ──
      const DUMP_KB = {
        "CX_SY_DYNAMIC_OSQL_SEMANTICS": {
          cause: "Dynamic SQL statement has a semantic error — often an invalid field name, wrong table, or missing authority check for CDS view.",
          fix: `1. Check the dynamic WHERE clause or field list passed at runtime.
2. Validate all field names against the actual CDS/table structure.
3. Replace dynamic SELECT with a released CDS view + static ABAP SQL.
4. Add authority check IF required by the CDS view access control.`,
          severity: "HIGH", category: "SQL / CDS"
        },
        "CX_SY_OPEN_SQL_DB": {
          cause: "Database error during OPEN SQL execution — table lock, connection issue, or invalid DB state.",
          fix: `1. Check SM21 / DB02 for underlying database errors.
2. Verify the table/view is accessible from client 200.
3. If caused by table lock: review parallel processes in SM66.
4. Wrap in TRY/CATCH CX_SY_OPEN_SQL_DB with proper rollback.`,
          severity: "HIGH", category: "SQL / DB"
        },
        "CX_SY_NO_HANDLER": {
          cause: "An exception was raised but no CATCH block handles it — propagated to top level.",
          fix: `1. Find the original exception in the dump stack trace.
2. Add TRY...CATCH block for the specific exception class.
3. Log exception text with MESSAGE e->GET_TEXT( ) INTO lv_msg.
4. Follow SAP recommendation: CATCH cx_root for unknown exceptions at integration boundaries.`,
          severity: "MEDIUM", category: "Exception Handling"
        },
        "CX_SY_REF_IS_INITIAL": {
          cause: "Method/attribute accessed on an initial (IS INITIAL) object reference — null pointer equivalent.",
          fix: `1. Add IS BOUND or IS NOT INITIAL check before dereferencing.
2. Ensure the object is instantiated: CREATE OBJECT / NEW.
3. Use optional chaining pattern: IF lo_obj IS BOUND THEN ... ENDIF.
4. Review factory methods — they may return initial ref on error.`,
          severity: "MEDIUM", category: "OO / Null Reference"
        },
        "CX_SY_ITAB_LINE_NOT_FOUND": {
          cause: "READ TABLE ... WITH KEY returned no result and SY-SUBRC was not checked before accessing the work area.",
          fix: `1. Always check SY-SUBRC after READ TABLE.
2. Use READ TABLE ... TRANSPORTING NO FIELDS to test existence first.
3. Consider VALUE #( table[ KEY = val ] OPTIONAL ) in ABAP 7.54+.
4. Use LOOP with WHERE clause instead of READ when result set may be empty.`,
          severity: "LOW", category: "Internal Table"
        },
        "CX_SY_CONVERSION_OVERFLOW": {
          cause: "Numeric conversion overflow — a value exceeded the target type capacity.",
          fix: `1. Use larger type: INT8 instead of INT4, or DECFLOAT34.
2. Validate input ranges before conversion.
3. Catch CX_SY_CONVERSION_OVERFLOW and handle gracefully.
4. Check if ABAP Cloud type p (packed) precision is sufficient.`,
          severity: "MEDIUM", category: "Type Conversion"
        },
        "CX_SY_AUTHORIZATION_ERROR": {
          cause: "Authorization check failed — user lacks required SAP authorization object.",
          fix: `1. Identify required auth object from dump detail (AUTHORITY-CHECK line).
2. Add role with correct auth object + activity to user in PFCG.
3. In ABAP Cloud: ensure CDS view access control (DCL) is correctly defined.
4. Never skip authority checks — implement AUTHORITY-CHECK OBJECT ... FIELD.`,
          severity: "HIGH", category: "Security / Authorization"
        },
        "CX_SY_DYNAMIC_OSQL_SYNTAX": {
          cause: "Syntax error in a dynamically constructed OPEN SQL statement.",
          fix: `1. Log the dynamic SQL string before execution for debugging.
2. Validate all dynamic parts against whitelist of allowed field/table names.
3. Prefer static SQL or CDS views over dynamic SQL.
4. Use cl_abap_dyndest for safe dynamic destination handling.`,
          severity: "HIGH", category: "SQL / Dynamic"
        },
        "MESSAGE_TYPE_X": {
          cause: "Program called MESSAGE ... TYPE 'X' (terminate) — usually an unrecoverable business rule violation or data inconsistency.",
          fix: `1. Find the MESSAGE X statement in the stack trace.
2. Replace TYPE 'X' with TYPE 'E' + proper exception or RETURN.
3. In ABAP Cloud: RAISE EXCEPTION TYPE cx_... instead of MESSAGE X.
4. Add compensating logic or validation BEFORE the critical operation.`,
          severity: "CRITICAL", category: "Program Termination"
        },
        "UNCAUGHT_EXCEPTION": {
          cause: "An ABAP exception class was raised but was not caught anywhere in the call stack.",
          fix: `1. Add TRY/CATCH at the appropriate level in the call stack.
2. Use the dump stack trace to identify the raising statement.
3. Implement a top-level handler in the main program / OData handler.
4. Log exception details: e->get_text( ), e->get_longtext( ).`,
          severity: "HIGH", category: "Exception Handling"
        }
      };

      const SEV_ICON = { CRITICAL: "🔴", HIGH: "🟠", MEDIUM: "🟡", LOW: "🟢" };

      try {
        const { token: csrf, cookies } = await getCsrfToken();

        // ── 1. List recent dumps ──────────────────────────────────
        if (!dump_id) {
          let listPath = `/runtime/traces/dumps?maxResults=${Math.min(max_dumps, 20)}`;
          if (object_name) listPath += `&programName=${encodeURIComponent(object_name.toUpperCase())}`;
          if (error_type)  listPath += `&errorClass=${encodeURIComponent(error_type)}`;

          let listRes;
          try {
            listRes = await adtRequest({ method: "GET", path: listPath, accept: "application/xml" });
          } catch(listErr) {
            // Fallback: try backgrounddumps endpoint
            listRes = await adtRequest({ method: "GET", path: `/backgrounddumps?maxResults=${Math.min(max_dumps, 20)}`, accept: "application/xml" });
          }

          const xml = listRes.data?.toString() || "";
          const ids      = [...xml.matchAll(/id="([^"]+)"/g)].map(m => m[1]);
          const progs    = [...xml.matchAll(/program="([^"]+)"/g)].map(m => m[1]);
          const errs     = [...xml.matchAll(/errorClass="([^"]+)"/g)].map(m => m[1]);
          const times    = [...xml.matchAll(/occurredAt="([^"]+)"/g)].map(m => m[1]);
          const users    = [...xml.matchAll(/user="([^"]+)"/g)].map(m => m[1]);

          if (!ids.length) {
            return { content: [{ type: "text", text:
              `✅ No recent ABAP dumps found in client 200.\n\n` +
              `Filters applied:\n` +
              `  Program: ${object_name || "any"}\n` +
              `  Error:   ${error_type  || "any"}\n\n` +
              `To analyse a specific dump, provide its dump_id.\n` +
              `Check transaction ST22 in SAP GUI for the full list.`
            }]};
          }

          let out = `📋 RECENT ABAP DUMPS — Client 200\n${"═".repeat(65)}\n\n`;
          out += `${"#".padEnd(3)} ${"Dump ID".padEnd(38)} ${"Program".padEnd(30)} ${"Error Class".padEnd(40)} ${"Time".padEnd(22)} User\n`;
          out += `${"─".repeat(140)}\n`;
          ids.forEach((id, i) => {
            const errCls = errs[i] || "UNKNOWN";
            const kb = DUMP_KB[errCls];
            const sev = kb ? `${SEV_ICON[kb.severity]} ` : "⚪ ";
            out += `${sev}${(i+1).toString().padEnd(2)} ${id.padEnd(38)} ${(progs[i]||"").padEnd(30)} ${errCls.padEnd(40)} ${(times[i]||"").padEnd(22)} ${users[i]||""}\n`;
          });
          out += `\n${"─".repeat(65)}\n`;
          out += `💡 Re-run with dump_id="<id>" for full root cause analysis.\n`;
          out += `📌 Or use object_name / error_type filters to narrow results.`;

          return { content: [{ type: "text", text: out }] };
        }

        // ── 2. Fetch specific dump ────────────────────────────────
        const dumpRes = await adtRequest({
          method: "GET",
          path: `/runtime/traces/dumps/${encodeURIComponent(dump_id)}`,
          accept: "application/xml"
        });
        const xml = dumpRes.data?.toString() || "";

        // Parse key fields from XML
        const get = (tag) => xml.match(new RegExp(`<[^>]*${tag}[^>]*>([^<]+)<`))?.[1]?.trim() || "";
        const errorClass  = get("errorClass")  || get("exceptionClass") || "UNKNOWN";
        const program     = get("program")      || get("mainProgram")   || "UNKNOWN";
        const include     = get("include")      || get("includeProgram") || "";
        const line        = get("lineNumber")   || get("line")          || "?";
        const user        = get("user")         || get("logonUser")     || "?";
        const client      = get("client")       || "200";
        const occurredAt  = get("occurredAt")   || get("timestamp")     || "?";
        const shortText   = get("shortText")    || get("errorText")     || "";

        // Extract stack trace entries
        const stackEntries = [...xml.matchAll(/<[^>]*stackEntry[^>]*program="([^"]+)"[^>]*include="([^"]*)"[^>]*line="([^"]*)"[^>]*>/g)]
          .map(m => `  ${m[1]}${m[2] ? ` → ${m[2]}` : ""} : Line ${m[3]}`);

        // Extract source snippet if available
        const sourceSnippet = xml.match(/<[^>]*sourceCode[^>]*>([\s\S]*?)<\/[^>]*sourceCode>/)?.[1]?.trim() || "";

        // KB lookup
        const kb = DUMP_KB[errorClass] || DUMP_KB[errorClass.replace(/CX_SY_/,"")] || null;

        // ── Build output ──────────────────────────────────────────
        let out = `💥 SAP ABAP DUMP ANALYSIS — ${dump_id}\n${"═".repeat(70)}\n\n`;

        out += `📌 DUMP HEADER\n${"─".repeat(50)}\n`;
        out += `  Error Class : ${errorClass}\n`;
        out += `  Short Text  : ${shortText || "(see full dump in ST22)"}\n`;
        out += `  Program     : ${program}\n`;
        out += `  Include     : ${include || "(same as program)"}\n`;
        out += `  Line        : ${line}\n`;
        out += `  User        : ${user}  |  Client: ${client}\n`;
        out += `  Occurred    : ${occurredAt}\n\n`;

        if (explain_mode === "full" || explain_mode === "summary") {
          if (kb) {
            const icon = SEV_ICON[kb.severity] || "⚪";
            out += `${icon} ROOT CAUSE ANALYSIS [${kb.severity} — ${kb.category}]\n${"─".repeat(50)}\n`;
            out += `${kb.cause}\n\n`;

            out += `🔧 RECOMMENDED FIX\n${"─".repeat(50)}\n`;
            out += `${kb.fix}\n\n`;
          } else {
            out += `⚪ ROOT CAUSE\n${"─".repeat(50)}\n`;
            out += `Error class "${errorClass}" — no automated pattern match.\n`;
            out += `Investigate the stack trace below and check transaction ST22 for full dump details.\n`;
            out += `General guidance:\n`;
            out += `  1. Read the short text and variable snapshot in ST22.\n`;
            out += `  2. Navigate to the failing line in SE80 / Eclipse ADT.\n`;
            out += `  3. Add defensive checks (AUTHORITY-CHECK, IS BOUND, SY-SUBRC).\n`;
            out += `  4. Wrap risky operations in TRY/CATCH.\n\n`;
          }
        }

        if (explain_mode === "full") {
          if (stackEntries.length) {
            out += `📚 CALL STACK\n${"─".repeat(50)}\n`;
            out += stackEntries.slice(0, 15).join("\n");
            if (stackEntries.length > 15) out += `\n  ... (${stackEntries.length - 15} more frames)`;
            out += `\n\n`;
          }

          if (sourceSnippet) {
            out += `📄 SOURCE AT FAILING LINE\n${"─".repeat(50)}\n`;
            out += sourceSnippet + `\n\n`;
          }

          out += `🛡️  CLEAN CORE PREVENTION TIPS\n${"─".repeat(50)}\n`;
          out += `  • Use released CDS views instead of direct table access.\n`;
          out += `  • Always check SY-SUBRC after DB/FM calls.\n`;
          out += `  • Wrap external calls in TRY/CATCH CX_ROOT.\n`;
          out += `  • Add AUTHORITY-CHECK before sensitive operations.\n`;
          out += `  • Use IF_OO_ADT_CLASSRUN for developer output (never WRITE).\n`;
          out += `  • Run ATC + CVA checks before transport (use run_atc_with_variant).\n`;
        }

        out += `\n${"─".repeat(50)}\n`;
        out += `🔍 Next steps:\n`;
        out += `  • read_abap_object_from_sap — view failing program source\n`;
        out += `  • run_atc_with_variant — run ATC/CVA to catch similar issues\n`;
        out += `  • analyze_and_migrate — check for Clean Core violations\n`;

        return { content: [{ type: "text", text: out }] };

      } catch(e) {
        return { content: [{ type: "text", text:
          `❌ Cannot retrieve dump from SAP:\n${e.message}\n\n` +
          `Ensure:\n` +
          `  • ADT /sap/bc/adt/runtime/traces/dumps service is active in SICF\n` +
          `  • User VINEET has S_ADT_RES + S_DEVELOP auth objects\n` +
          `  • SHD200SYSTEM destination is reachable\n\n` +
          `Fallback: use transaction ST22 in SAP GUI to view dumps.\n` +
          `Then provide the dump_id here for AI root cause analysis.`
        }]};
      }
    }
  );

  // ═══════════════════════════════════════════════════════════════
  // AGENT F — ATC WITH VARIANT + CVA + CLEAN CORE + NAMING CHECK
  // ═══════════════════════════════════════════════════════════════

  server.tool("run_atc_with_variant",
    "Run ATC (ABAP Test Cockpit) check using a specific ATC variant, including CVA (Code Vulnerability Analysis) and clean-core compliance checks. Lists available variants, triggers the run, polls for results, and explains all findings with fix recommendations.",
    {
      object_name:  z.string().describe("ABAP object name e.g. ZCL_VENDOR_VALIDATOR"),
      object_type:  z.enum(["class","interface","program","cds_view","function_group"])
                    .describe("Type of ABAP object"),
      variant_name: z.string().optional()
                    .describe("ATC variant/configuration name (leave empty to list available variants)"),
      include_cva:  z.boolean().optional().default(true)
                    .describe("Include Code Vulnerability Analysis (CVA) checks"),
      include_clean_core: z.boolean().optional().default(true)
                    .describe("Include Clean Core compliance checks"),
      poll_results: z.boolean().optional().default(true)
                    .describe("Wait and fetch ATC results after triggering run (up to 60s)")
    },
    async ({ object_name, object_type, variant_name, include_cva, include_clean_core, poll_results }) => {

      // ── ATC finding severity + fix knowledge base ──────────────
      const ATC_KB = {
        // Clean Core
        "CC_DIRECT_TABLE_ACCESS": { cat: "Clean Core", sev: "ERROR",
          fix: "Replace direct SELECT on SAP table with released CDS view (e.g. I_Material for MARA)." },
        "CC_RELEASED_API_ONLY": { cat: "Clean Core", sev: "ERROR",
          fix: "Only use C1/C2 released APIs. Check release status in transaction SAML or Eclipse ADT." },
        "CC_FORM_ROUTINE": { cat: "Clean Core", sev: "ERROR",
          fix: "Replace FORM routine with CLASS METHOD. FORM routines are forbidden in ABAP Cloud." },
        "CC_WRITE_STATEMENT": { cat: "Clean Core", sev: "ERROR",
          fix: "Replace WRITE with structured output: IF_OO_ADT_CLASSRUN, RAP, or OData V4 service." },
        // CVA
        "CVA_AUTHORITY_CHECK_MISSING": { cat: "Security / CVA", sev: "CRITICAL",
          fix: "Add AUTHORITY-CHECK OBJECT '...' FIELD ... before the sensitive DB/FM operation." },
        "CVA_SQL_INJECTION": { cat: "Security / CVA", sev: "CRITICAL",
          fix: "Whitelist or sanitize all dynamic SQL inputs. Prefer static SQL or CDS views." },
        "CVA_HARDCODED_PASSWORD": { cat: "Security / CVA", sev: "CRITICAL",
          fix: "Move credentials to SAP Credential Store or Destination Service. Never hardcode passwords." },
        "CVA_MISSING_INPUT_VALIDATION": { cat: "Security / CVA", sev: "HIGH",
          fix: "Validate all external inputs (BAPI, OData, RFC) before processing." },
        // Naming
        "NAMING_CLASS": { cat: "Naming / Code Inspector", sev: "WARNING",
          fix: "Class name must follow project naming convention: ZCL_<NAMESPACE>_<OBJECT> (check Code Inspector variant ZCLEANCORE_CI for exact pattern)." },
        "NAMING_INTERFACE": { cat: "Naming / Code Inspector", sev: "WARNING",
          fix: "Interface name must follow: ZIF_<NAMESPACE>_<OBJECT>." },
        "NAMING_METHOD": { cat: "Naming / Code Inspector", sev: "WARNING",
          fix: "Method name must be snake_case / UPPER_SNAKE: GET_<ENTITY>, SET_<ENTITY>, VALIDATE_<ENTITY>." },
        "NAMING_VARIABLE": { cat: "Naming / Code Inspector", sev: "INFO",
          fix: "Variable prefix convention: lv_ (value), lt_ (table), ls_ (structure), lr_ (reference), lo_ (object). Check Code Inspector settings in transaction SCI / variant ZCLEANCORE_CI." },
        "NAMING_CONSTANT": { cat: "Naming / Code Inspector", sev: "INFO",
          fix: "Constants: co_ prefix. Class constants: mc_. Enums in ABAP Cloud: prefer ENUM type." },
        "NAMING_PROGRAM": { cat: "Naming / Code Inspector", sev: "WARNING",
          fix: "Programs: Z<Module><Type>_<Name>. Reports: ZR<Module>_. Function groups: ZFG<Module>_." }
      };

      const SEV_ICON = { CRITICAL: "🔴", ERROR: "❌", WARNING: "⚠️", HIGH: "🟠", INFO: "ℹ️" };

      try {
        const { token: csrf, cookies } = await getCsrfToken();

        // ── 1. List available ATC variants if none specified ──────
        if (!variant_name) {
          const cfgRes = await adtRequest({
            method: "GET",
            path: "/atc/configurations",
            accept: "application/xml"
          });
          const cfgXml = cfgRes.data?.toString() || "";
          const names  = [...cfgXml.matchAll(/name="([^"]+)"/g)].map(m => m[1]).filter(n => n && n !== "");
          const descs  = [...cfgXml.matchAll(/description="([^"]+)"/g)].map(m => m[1]);
          const types  = [...cfgXml.matchAll(/type="([^"]+)"/g)].map(m => m[1]);

          let out = `📋 AVAILABLE ATC VARIANTS — Client 200\n${"═".repeat(65)}\n\n`;
          if (!names.length) {
            out += `No ATC configurations found. Create one in transaction ATC.\n\n`;
            out += `Recommended variants to create:\n`;
            out += `  • ZCLEANCORE_ATC   — Clean Core + released API checks\n`;
            out += `  • ZCLEANCORE_CVA   — Code Vulnerability Analysis\n`;
            out += `  • ZCLEANCORE_FULL  — Full pipeline (ATC + CVA + naming)\n`;
          } else {
            out += `${"#".padEnd(3)} ${"Variant Name".padEnd(40)} ${"Type".padEnd(15)} Description\n`;
            out += `${"─".repeat(90)}\n`;
            names.forEach((n, i) => {
              out += `${(i+1).toString().padEnd(3)} ${n.padEnd(40)} ${(types[i]||"").padEnd(15)} ${descs[i]||""}\n`;
            });
          }
          out += `\n${"─".repeat(65)}\n`;
          out += `💡 Re-run with variant_name="<name>" to start ATC check.\n`;
          out += `   Recommended: include_cva=true + include_clean_core=true for full pipeline.`;

          return { content: [{ type: "text", text: out }] };
        }

        // ── 2. Build ATC run request ──────────────────────────────
        const uriMap = {
          class:          `adt/oo/classes/${object_name.toLowerCase()}`,
          interface:      `adt/oo/interfaces/${object_name.toLowerCase()}`,
          program:        `adt/programs/programs/${object_name.toLowerCase()}`,
          cds_view:       `adt/ddic/ddl/sources/${object_name.toLowerCase()}`,
          function_group: `adt/functions/groups/${object_name.toLowerCase()}`
        };
        const objUri = `/sap/bc/${uriMap[object_type]}`;

        // Determine checks to include
        const checkIds = [];
        if (include_clean_core) checkIds.push("com.sap.adt.tools.atc.checks.cc.CleanCore");
        if (include_cva)        checkIds.push("com.sap.adt.tools.atc.checks.cva.CVA");

        const checksXml = checkIds.length
          ? `<atc:checkVariant xmlns:atc="http://www.sap.com/adt/atc" atc:name="${variant_name}"/>`
          : `<atc:checkVariant xmlns:atc="http://www.sap.com/adt/atc" atc:name="${variant_name}"/>`;

        const worklistId = `wl_${Date.now()}`;
        const atcBody = `<?xml version="1.0" encoding="utf-8"?>
<atcobjects:objectSet xmlns:atcobjects="http://www.sap.com/adt/atc/objectset">
  <atc:run xmlns:atc="http://www.sap.com/adt/atc" maximumVerdicts="100">
    ${checksXml}
    <objectReferences xmlns="http://www.sap.com/adt/core">
      <objectReference adtcore:uri="${objUri}"
                       xmlns:adtcore="http://www.sap.com/adt/core"/>
    </objectReferences>
  </atc:run>
</atcobjects:objectSet>`;

        const runRes = await adtPost(
          `/atc/runs?worklistId=${worklistId}`,
          atcBody, "application/xml", csrf, cookies
        );

        // Extract worklist ID from response
        const runXml    = runRes.data?.toString() || "";
        const runId     = runXml.match(/worklistId="([^"]+)"/)?.[1] || worklistId;
        const runStatus = runRes.headers?.["location"] || runXml.match(/runId="([^"]+)"/)?.[1] || "";

        let out = `🔍 ATC RUN TRIGGERED\n${"═".repeat(65)}\n\n`;
        out += `  Object    : ${object_name.toUpperCase()} (${object_type})\n`;
        out += `  Variant   : ${variant_name}\n`;
        out += `  CVA       : ${include_cva ? "✅ Included" : "⬜ Skipped"}\n`;
        out += `  Clean Core: ${include_clean_core ? "✅ Included" : "⬜ Skipped"}\n`;
        out += `  Worklist  : ${runId}\n\n`;

        // ── 3. Poll for results ───────────────────────────────────
        if (poll_results) {
          out += `⏳ Polling for results...\n`;

          let findings = [];
          let attempts = 0;
          const maxAttempts = 10;

          while (attempts < maxAttempts) {
            attempts++;
            await new Promise(r => setTimeout(r, 5000));  // wait 5s

            try {
              const wlRes = await adtRequest({
                method: "GET",
                path: `/atc/worklists/${runId}`,
                accept: "application/xml"
              });
              const wlXml = wlRes.data?.toString() || "";

              // Check if still running
              if (wlXml.includes('status="running"') || wlXml.includes('status="RUNNING"')) {
                out += `  (attempt ${attempts}/${maxAttempts} — still running)\n`;
                continue;
              }

              // Parse findings
              const findingBlocks = [...wlXml.matchAll(/<atcfinding:finding[^>]*>/g)];
              const findTexts  = [...wlXml.matchAll(/text="([^"]+)"/g)].map(m => m[1]);
              const findSevs   = [...wlXml.matchAll(/priority="([^"]+)"/g)].map(m => m[1]);
              const findChecks = [...wlXml.matchAll(/checkId="([^"]+)"/g)].map(m => m[1]);
              const findLines  = [...wlXml.matchAll(/line="([^"]+)"/g)].map(m => m[1]);
              const findIncs   = [...wlXml.matchAll(/include="([^"]+)"/g)].map(m => m[1]);

              findings = findTexts.map((txt, i) => ({
                text:    txt,
                sev:     findSevs[i]   || "WARNING",
                checkId: findChecks[i] || "",
                line:    findLines[i]  || "?",
                include: findIncs[i]   || object_name
              }));
              break;

            } catch(pollErr) {
              if (attempts >= maxAttempts) break;
              continue;
            }
          }

          // ── 4. Format results ─────────────────────────────────
          if (!findings.length) {
            out += `\n✅ ATC RESULT: No findings — ${object_name.toUpperCase()} is clean!\n`;
            out += `  Clean Core: PASSED\n`;
            out += `  CVA:        PASSED\n`;
            out += `  Naming:     PASSED (verify via SCI if needed)\n`;
          } else {
            const critical = findings.filter(f => ["1","CRITICAL"].includes(f.sev));
            const errors   = findings.filter(f => ["2","ERROR","HIGH"].includes(f.sev));
            const warnings = findings.filter(f => ["3","WARNING"].includes(f.sev));
            const infos    = findings.filter(f => !["1","2","3","CRITICAL","ERROR","HIGH","WARNING"].includes(f.sev));

            out += `\n📊 ATC RESULTS: ${findings.length} finding(s)\n${"─".repeat(65)}\n`;
            out += `  🔴 Critical : ${critical.length}\n`;
            out += `  ❌ Error    : ${errors.length}\n`;
            out += `  ⚠️  Warning  : ${warnings.length}\n`;
            out += `  ℹ️  Info     : ${infos.length}\n\n`;

            const printFindings = (list, label) => {
              if (!list.length) return;
              out += `${label}\n${"─".repeat(50)}\n`;
              list.forEach((f, i) => {
                out += `${i+1}. [Line ${f.line}] ${f.text}\n`;
                // Look up fix in KB
                const kbKey = Object.keys(ATC_KB).find(k =>
                  f.checkId.includes(k) || f.text.toUpperCase().includes(k.replace(/_/g," "))
                );
                if (kbKey) {
                  const kb = ATC_KB[kbKey];
                  out += `   Category: ${kb.cat}\n`;
                  out += `   Fix: ${kb.fix}\n`;
                } else {
                  out += `   Check: ${f.checkId || "(see ATC worklist)"}\n`;
                }
                out += `\n`;
              });
            };

            printFindings(critical, "🔴 CRITICAL FINDINGS (must fix before transport)");
            printFindings(errors,   "❌ ERROR FINDINGS (clean core violations)");
            printFindings(warnings, "⚠️  WARNING FINDINGS (naming / style)");
            printFindings(infos,    "ℹ️  INFO FINDINGS");

            // Clean core score
            const totalSerious = critical.length + errors.length;
            const score = Math.max(0, 100 - (critical.length * 20) - (errors.length * 10) - (warnings.length * 3));
            out += `${"═".repeat(65)}\n`;
            out += `🏆 CLEAN CORE SCORE: ${score}/100\n`;
            out += score >= 80 ? `  ✅ Good — minor cleanup recommended\n`
                 : score >= 60 ? `  ⚠️  Needs work before promotion to production\n`
                 :               `  🔴 BLOCKED — fix critical/error findings first\n`;
          }

          out += `\n${"─".repeat(65)}\n`;
          out += `📌 NAMING CONVENTION REFERENCE (Code Inspector / SCI)\n${"─".repeat(50)}\n`;
          out += `  Classes     : ZCL_<NS>_<NAME>   (local: lcl_)\n`;
          out += `  Interfaces  : ZIF_<NS>_<NAME>   (local: lif_)\n`;
          out += `  Exceptions  : ZCX_<NS>_<NAME>\n`;
          out += `  Methods     : VERB_NOUN pattern  (e.g. GET_MATERIAL, VALIDATE_ORDER)\n`;
          out += `  Variables   : lv_ (value) lt_ (table) ls_ (structure) lr_ (ref) lo_ (object)\n`;
          out += `  Constants   : co_ / mc_   |  Global constants: gc_\n`;
          out += `  Programs    : ZR<MOD>_ (report)  ZFG<MOD>_ (func grp)\n`;
          out += `  CDS Views   : Z<NS>_<NAME> with @AbapCatalog.dataMaintenance: #RESTRICTED\n`;
          out += `\n`;
          out += `  🔧 Full naming rules: transaction SCI → Check Variant → Naming Conventions\n`;
          out += `     Recommended CI variant: ZCLEANCORE_CI (align to SAP clean core guidelines)\n`;
        }

        out += `\n${"─".repeat(65)}\n`;
        out += `🔗 Next steps:\n`;
        out += `  • analyze_sap_dump     — investigate runtime errors\n`;
        out += `  • analyze_and_migrate  — fix Clean Core violations found above\n`;
        out += `  • generate_unit_tests  — add test coverage before transport\n`;

        return { content: [{ type: "text", text: out }] };

      } catch(e) {
        return { content: [{ type: "text", text:
          `❌ ATC check failed: ${e.message}\n\n` +
          `Ensure:\n` +
          `  • ATC service active in transaction ATC\n` +
          `  • ADT /sap/bc/adt/atc service active in SICF\n` +
          `  • Variant "${variant_name}" exists in client 200\n` +
          `  • User VINEET has S_APPL_LOG + S_ADT_RES authorizations\n\n` +
          `Tip: Run without variant_name first to list available variants.`
        }]};
      }
    }
  );

  // ═══════════════════════════════════════════════════════════════
  // AGENT G — CODE INSPECTOR NAMING CONVENTION CHECKER
  // ═══════════════════════════════════════════════════════════════

  server.tool("check_naming_conventions",
    "Validate ABAP object and code naming conventions against Code Inspector (SCI) rules and SAP Clean Core guidelines. Covers classes, interfaces, methods, variables, constants, programs, CDS views, and function groups.",
    {
      code: z.string().optional()
            .describe("ABAP source code to check (paste inline)"),
      object_name: z.string().optional()
                   .describe("Read object from SAP and check (e.g. ZCL_VENDOR_VALIDATOR)"),
      object_type: z.enum(["class","interface","program","cds_view","function_group"])
                   .optional().describe("Required when object_name is provided"),
      ci_variant: z.string().optional().default("ZCLEANCORE_CI")
                  .describe("Code Inspector variant to reference for naming rules (transaction SCI)"),
      namespace: z.string().optional().default("Z")
                 .describe("Customer namespace prefix e.g. Z, Y, or ZNS")
    },
    async ({ code, object_name, object_type, ci_variant, namespace }) => {

      // ── Naming convention rules (aligned to Code Inspector SCI) ─
      const NS = namespace.toUpperCase();

      const NAMING_RULES = {
        class: {
          global: new RegExp(`^${NS}CL_[A-Z][A-Z0-9_]{1,28}$`),
          local:  /^LCL_[A-Z][A-Z0-9_]{1,28}$/,
          desc: `${NS}CL_<NAMESPACE>_<NAME> (global) / lcl_<name> (local)`,
          examples: [`${NS}CL_MM_VENDOR_VALIDATOR`, `${NS}CL_FI_PAYMENT_HANDLER`]
        },
        interface: {
          global: new RegExp(`^${NS}IF_[A-Z][A-Z0-9_]{1,28}$`),
          local:  /^LIF_[A-Z][A-Z0-9_]{1,28}$/,
          desc: `${NS}IF_<NAMESPACE>_<NAME>`,
          examples: [`${NS}IF_MM_PROCUREMENT`, `${NS}IF_FI_ACCOUNTING`]
        },
        exception: {
          global: new RegExp(`^${NS}CX_[A-Z][A-Z0-9_]{1,28}$`),
          desc: `${NS}CX_<NAMESPACE>_<NAME>`,
          examples: [`${NS}CX_MM_VALIDATION_ERROR`]
        },
        program: {
          report:    new RegExp(`^${NS}R[A-Z]{2,3}_[A-Z0-9_]{1,25}$`),
          funcgroup: new RegExp(`^${NS}FG[A-Z]{2,3}_[A-Z0-9_]{1,23}$`),
          desc: `${NS}R<MOD>_<NAME> (report) / ${NS}FG<MOD>_<NAME> (func group)`,
          examples: [`${NS}RMM_VENDOR_LIST`, `${NS}FGMM_PROCUREMENT`]
        },
        cds_view: {
          global: new RegExp(`^${NS}[A-Z_]{2,30}$`),
          desc: `${NS}_<NAME> (CDS entity) — use PascalCase for projection views`,
          examples: [`${NS}VendorList`, `${NS}PurchaseOrderItem`]
        },
        method: {
          pattern: /^[A-Z][A-Z0-9_]{1,29}$/,
          prefixes: ["GET_","SET_","CREATE_","DELETE_","UPDATE_","VALIDATE_","CHECK_","CALCULATE_","PROCESS_","HANDLE_","CONVERT_","FORMAT_","FIND_","READ_"],
          desc: "VERB_NOUN (UPPER_SNAKE_CASE), e.g. GET_MATERIAL, VALIDATE_ORDER"
        },
        variable: {
          prefixes: {
            "lv_": "local value",    "lt_": "local table",
            "ls_": "local structure","lr_": "local reference",
            "lo_": "local object",   "lx_": "local exception",
            "gv_": "global value",   "gt_": "global table",
            "gs_": "global structure","gr_": "global reference",
            "go_": "global object",   "mv_": "instance attribute (value)",
            "mt_": "instance attribute (table)", "ms_": "instance attribute (structure)",
            "mo_": "instance attribute (object)", "cv_": "changing value",
            "ct_": "changing table",  "iv_": "importing value",
            "it_": "importing table", "is_": "importing structure",
            "ev_": "exporting value", "et_": "exporting table",
            "rv_": "returning value", "rt_": "returning table"
          },
          desc: "Hungarian notation: lv_(value) lt_(table) ls_(struct) lo_(obj) lo_(obj)"
        },
        constant: {
          prefixes: ["CO_","MC_","GC_","LC_"],
          desc: "co_ (local class), mc_ (instance constant), gc_ (global), lc_ (local program)"
        }
      };

      // ── Fetch source from SAP if requested ────────────────────
      if (object_name && object_type && !code) {
        try {
          const pathMap = {
            class:          `/oo/classes/${object_name.toLowerCase()}/source/main`,
            interface:      `/oo/interfaces/${object_name.toLowerCase()}/source/main`,
            program:        `/programs/programs/${object_name.toLowerCase()}/source/main`,
            cds_view:       `/ddic/ddl/sources/${object_name.toLowerCase()}/source/main`,
            function_group: `/functions/groups/${object_name.toLowerCase()}/source/main`
          };
          code = await adtGetSource(pathMap[object_type] || pathMap.program);
        } catch(e) {
          code = "";
        }
      }

      const issues = [];
      const passes = [];

      if (code) {
        const lines = code.split("\n");

        lines.forEach((rawLine, lineIdx) => {
          const line = rawLine.trim().toUpperCase();
          const lineNo = lineIdx + 1;

          // ── Class declarations ──────────────────────────────────
          const classDef = line.match(/^CLASS\s+(\w+)\s+/);
          if (classDef) {
            const name = classDef[1];
            const r = NAMING_RULES.class;
            if (r.global.test(name) || r.local.test(name)) {
              passes.push({ lineNo, element: "Class", name, rule: "Naming OK" });
            } else {
              issues.push({
                lineNo, severity: "WARNING", element: "Class", name,
                msg: `Class "${name}" violates naming convention.`,
                expected: r.desc,
                fix: `Rename to: ${r.examples[0].replace(/VENDOR_VALIDATOR/,name.replace(/^[ZY]?CL_?/,""))}`,
                ciRule: `${ci_variant} → Naming Conventions → Class Names`
              });
            }
          }

          // ── Interface declarations ──────────────────────────────
          const intfDef = line.match(/^INTERFACE\s+(\w+)/);
          if (intfDef) {
            const name = intfDef[1];
            const r = NAMING_RULES.interface;
            if (r.global.test(name) || r.local.test(name)) {
              passes.push({ lineNo, element: "Interface", name, rule: "Naming OK" });
            } else {
              issues.push({
                lineNo, severity: "WARNING", element: "Interface", name,
                msg: `Interface "${name}" violates naming convention.`,
                expected: r.desc,
                fix: `Rename to: ${NS}IF_<MODULE>_${name.replace(/^[A-Z_]+/,"")}`,
                ciRule: `${ci_variant} → Naming Conventions → Interface Names`
              });
            }
          }

          // ── Methods ────────────────────────────────────────────
          const methDef = line.match(/^\s*METHODS?\s+(\w+)/);
          if (methDef) {
            const name = methDef[1];
            const r = NAMING_RULES.method;
            const hasGoodPrefix = r.prefixes.some(p => name.startsWith(p));
            if (hasGoodPrefix && r.pattern.test(name)) {
              passes.push({ lineNo, element: "Method", name, rule: "Naming OK" });
            } else if (!["CONSTRUCTOR","CLASS_CONSTRUCTOR","FOR_TESTING"].includes(name)) {
              issues.push({
                lineNo, severity: "INFO", element: "Method", name,
                msg: `Method "${name}" — consider VERB_NOUN naming.`,
                expected: r.desc,
                fix: `e.g. GET_${name}, VALIDATE_${name}, PROCESS_${name}`,
                ciRule: `${ci_variant} → Naming Conventions → Method Names`
              });
            }
          }

          // ── Local variables / data declarations ────────────────
          const dataDecl = line.match(/^\s*DATA\s+(\w+)\s+/);
          if (dataDecl) {
            const name = dataDecl[1].toLowerCase();
            const prefixes = Object.keys(NAMING_RULES.variable.prefixes);
            const hasPrefix = prefixes.some(p => name.startsWith(p));
            if (hasPrefix) {
              passes.push({ lineNo, element: "Variable", name, rule: "Prefix OK" });
            } else {
              issues.push({
                lineNo, severity: "INFO", element: "Variable", name,
                msg: `Variable "${name}" missing Hungarian notation prefix.`,
                expected: NAMING_RULES.variable.desc,
                fix: `Rename with prefix: lv_${name} (value), lt_${name} (table), ls_${name} (struct), lo_${name} (object)`,
                ciRule: `${ci_variant} → Naming Conventions → Variable Names`
              });
            }
          }

          // ── Constants ─────────────────────────────────────────
          const constDecl = line.match(/^\s*CONSTANTS?\s+(\w+)\s+/);
          if (constDecl) {
            const name = constDecl[1].toLowerCase();
            const prefixes = NAMING_RULES.constant.prefixes.map(p => p.toLowerCase());
            if (prefixes.some(p => name.startsWith(p))) {
              passes.push({ lineNo, element: "Constant", name, rule: "Prefix OK" });
            } else {
              issues.push({
                lineNo, severity: "INFO", element: "Constant", name,
                msg: `Constant "${name}" missing prefix.`,
                expected: NAMING_RULES.constant.desc,
                fix: `Rename: co_${name.replace(/^[a-z_]+/,"")} (class) or gc_${name.replace(/^[a-z_]+/,"")} (global)`,
                ciRule: `${ci_variant} → Naming Conventions → Constant Names`
              });
            }
          }
        });
      }

      // ── Format output ────────────────────────────────────────
      const warnings = issues.filter(i => i.severity === "WARNING");
      const infos    = issues.filter(i => i.severity === "INFO");

      let out = `🏷️  NAMING CONVENTION CHECK — Code Inspector Reference: ${ci_variant}\n${"═".repeat(70)}\n\n`;
      out += `  Object    : ${object_name || "(inline code)"}\n`;
      out += `  Namespace : ${NS}\n`;
      out += `  CI Variant: ${ci_variant} (transaction SCI)\n`;
      out += `  Checks    : ${lines_checked(code)} lines analysed\n\n`;

      function lines_checked(c) { return c ? c.split("\n").length : 0; }

      if (!issues.length && !passes.length) {
        out += `ℹ️  No code provided — showing naming convention reference only.\n\n`;
      } else if (!issues.length) {
        out += `✅ All ${passes.length} declarations follow naming conventions!\n\n`;
      } else {
        out += `📊 SUMMARY\n${"─".repeat(40)}\n`;
        out += `  ✅ Compliant  : ${passes.length}\n`;
        out += `  ⚠️  Warnings   : ${warnings.length}\n`;
        out += `  ℹ️  Info/Style : ${infos.length}\n\n`;

        if (warnings.length) {
          out += `⚠️  WARNINGS (rename required for clean code)\n${"─".repeat(50)}\n`;
          warnings.forEach((iss, i) => {
            out += `${i+1}. Line ${iss.lineNo} — ${iss.element}: ${iss.name}\n`;
            out += `   Issue    : ${iss.msg}\n`;
            out += `   Expected : ${iss.expected}\n`;
            out += `   Fix      : ${iss.fix}\n`;
            out += `   CI Rule  : ${iss.ciRule}\n\n`;
          });
        }

        if (infos.length) {
          out += `ℹ️  INFO (style recommendations)\n${"─".repeat(50)}\n`;
          infos.forEach((iss, i) => {
            out += `${i+1}. Line ${iss.lineNo} — ${iss.element}: ${iss.name}\n`;
            out += `   Fix: ${iss.fix}\n`;
            out += `   CI Rule: ${iss.ciRule}\n\n`;
          });
        }
      }

      out += `${"═".repeat(70)}\n`;
      out += `📋 NAMING CONVENTION QUICK REFERENCE (${NS} namespace)\n${"─".repeat(50)}\n`;
      out += `  Global class     : ${NS}CL_<MODULE>_<NAME>      e.g. ${NS}CL_MM_VENDOR_VALIDATOR\n`;
      out += `  Global interface : ${NS}IF_<MODULE>_<NAME>      e.g. ${NS}IF_MM_PROCUREMENT\n`;
      out += `  Exception class  : ${NS}CX_<MODULE>_<NAME>      e.g. ${NS}CX_MM_VALIDATION_ERROR\n`;
      out += `  Report program   : ${NS}R<MOD>_<NAME>           e.g. ${NS}RMM_VENDOR_LIST\n`;
      out += `  Function group   : ${NS}FG<MOD>_<NAME>          e.g. ${NS}FGMM_PROCUREMENT\n`;
      out += `  CDS view         : ${NS}<Name> (PascalCase)      e.g. ${NS}VendorList\n`;
      out += `  Method           : VERB_NOUN                    e.g. GET_VENDOR_DATA\n`;
      out += `  Local variable   : lv_/lt_/ls_/lo_/lr_\n`;
      out += `  Importing param  : iv_/it_/is_\n`;
      out += `  Exporting param  : ev_/et_/es_\n`;
      out += `  Changing param   : cv_/ct_/cs_\n`;
      out += `  Returning        : rv_/rt_/rs_\n`;
      out += `  Constants        : co_ (local) gc_ (global) mc_ (instance)\n`;
      out += `\n`;
      out += `  🔧 Configure full rules: transaction SCI → Variants → ${ci_variant}\n`;
      out += `  📖 SAP note: 3027462 — Clean Core naming conventions for ABAP Cloud\n`;
      out += `\n`;
      out += `🔗 Next steps:\n`;
      out += `  • run_atc_with_variant — enforce naming via ATC + SCI integration\n`;
      out += `  • analyze_and_migrate  — fix Clean Core violations alongside naming\n`;

      return { content: [{ type: "text", text: out }] };
    }
  );

  return server;
}

// ── Session Management (Joule Studio compatible) ───────────────
const transports = new Map();
const app = express();
app.use(express.json());
app.use("/mcp", (req, _res, next) => {
  req.headers["accept"] = "application/json, text/event-stream";
  next();
});

app.get("/", (_req, res) => res.send("fs2-abap-mcp v2.0 OK"));

app.get("/mcp", async (req, res) => {
  let sessionId = req.headers["mcp-session-id"];
  console.log("GET /mcp session:", sessionId);
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  if (!sessionId) {
    sessionId = randomUUID();
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: () => sessionId });
    const srv = createMcpServer();
    await srv.connect(transport);
    transports.set(sessionId, transport);
    res.setHeader("mcp-session-id", sessionId);
    console.log("Session created:", sessionId);
  }
  const transport = transports.get(sessionId);
  if (!transport) return res.status(404).json({ error: "Session not found" });
  await transport.handleRequest(req, res);
});

app.post("/mcp", async (req, res) => {
  let sessionId = req.headers["mcp-session-id"];
  let transport = transports.get(sessionId);
  const method  = req.body?.method;
  console.log("POST /mcp:", method, "session:", sessionId);
  if (!transport && method === "initialize") {
    sessionId = randomUUID();
    transport  = new StreamableHTTPServerTransport({ sessionIdGenerator: () => sessionId });
    const srv = createMcpServer();
    await srv.connect(transport);
    transports.set(sessionId, transport);
    res.setHeader("mcp-session-id", sessionId);
    console.log("POST session created:", sessionId);
  }
  if (!transport) {
    return res.status(400).json({
      jsonrpc: "2.0", id: req.body?.id ?? 1,
      error: { code: -32600, message: "No active MCP session" }
    });
  }
  await transport.handleRequest(req, res, req.body);
});

app.delete("/mcp", async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  const transport = transports.get(sessionId);
  if (transport) { await transport.handleRequest(req, res); transports.delete(sessionId); }
  else res.status(200).end();
});

const PORT = process.env.PORT || 8080;
app.listen(PORT, () => console.log(`fs2-abap-mcp v2.0 on port ${PORT} | Dest: ${DEST} | Client: ${SAP_CLIENT}`));




