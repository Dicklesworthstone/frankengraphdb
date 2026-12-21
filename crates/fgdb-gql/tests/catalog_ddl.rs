//! Integration tests for graph/branch catalog DDL parsing, host capability
//! filtering, quoted identifiers, string/comment isolation, and statement
//! byte-offset diagnostics in `fgdb-gql` (issue #9).

#![forbid(unsafe_code)]

use fgdb_gql::{
    CatalogDdlErrorKind, CatalogScriptStep, GqlHostCapabilities, GqlParameters,
    GqlUnsupportedConstruct, GqlUnsupportedConstructKind, GraphBranchRef, GraphCatalogDdl,
    GraphRevisionSelector, PreparedGraphCatalogScript,
};

#[test]
fn parses_all_graph_and_branch_ddl_and_revision_selectors() {
    let text = concat!(
        "CREATE GRAPH social; ",
        "CREATE PROPERTY GRAPH IF NOT EXISTS analytics; ",
        "CREATE BRANCH what_if FROM social@trunk AT SEQ 4; ",
        "MERGE BRANCH social@what_if INTO social@trunk AT BASE 4; ",
        "DROP BRANCH IF EXISTS social@what_if RESTRICT; ",
        "DROP PROPERTY GRAPH IF EXISTS social RESTRICT"
    );
    let script = PreparedGraphCatalogScript::parse(text).expect("valid script");
    assert_eq!(script.steps().len(), 6);
    assert!(script.has_ddl());
    assert!(PreparedGraphCatalogScript::contains_catalog_syntax(text));

    assert!(matches!(
        &script.steps()[0],
        CatalogScriptStep::Ddl(GraphCatalogDdl::CreateGraph {
            name,
            if_not_exists: false,
            or_replace: false,
            property_graph: false,
            offset: 0,
        }) if name == "social"
    ));
    assert!(matches!(
        &script.steps()[1],
        CatalogScriptStep::Ddl(GraphCatalogDdl::CreateGraph {
            name,
            if_not_exists: true,
            property_graph: true,
            ..
        }) if name == "analytics"
    ));
    assert!(matches!(
        &script.steps()[2],
        CatalogScriptStep::Ddl(GraphCatalogDdl::CreateBranch {
            name,
            source_graph: Some(sg),
            source_branch: Some(sb),
            source_revision: GraphRevisionSelector::CommitSeq(4),
            ..
        }) if name == "what_if" && sg == "social" && sb == "trunk"
    ));
    assert!(matches!(
        &script.steps()[3],
        CatalogScriptStep::Ddl(GraphCatalogDdl::MergeBranch {
            source: GraphBranchRef { graph: Some(sg), branch: sb },
            target: Some(GraphBranchRef { graph: Some(tg), branch: tb }),
            expected_base: Some(4),
            ..
        }) if sg == "social" && sb == "what_if" && tg == "social" && tb == "trunk"
    ));
    assert!(matches!(
        &script.steps()[4],
        CatalogScriptStep::Ddl(GraphCatalogDdl::DropBranch {
            if_exists: true,
            restrict: true,
            ..
        })
    ));
    assert!(matches!(
        &script.steps()[5],
        CatalogScriptStep::Ddl(GraphCatalogDdl::DropGraph {
            name,
            if_exists: true,
            property_graph: true,
            restrict: true,
            ..
        }) if name == "social"
    ));
}

#[test]
fn quoted_identifiers_and_keywords_in_strings_and_comments_do_not_collide() {
    let text = concat!(
        "/* CREATE GRAPH comment_only */ CREATE GRAPH `my ``graph```; // DROP BRANCH comment\n",
        "CREATE BRANCH \"branch \"\"1\"\"\" FROM `my ``graph```@trunk; ",
        "AT BRANCH `my ``graph```@\"branch \"\"1\"\"\" ",
        "CREATE (:Person {note: 'CREATE GRAPH lit; MERGE BRANCH a INTO b; AT BRANCH x'})"
    );
    let script = PreparedGraphCatalogScript::parse(text).expect("parse quoted");
    assert_eq!(script.steps().len(), 3);
    assert!(matches!(
        &script.steps()[0],
        CatalogScriptStep::Ddl(GraphCatalogDdl::CreateGraph { name, offset: 32, .. })
            if name == "my `graph`"
    ));
    assert!(matches!(
        &script.steps()[1],
        CatalogScriptStep::Ddl(GraphCatalogDdl::CreateBranch {
            name,
            source_graph: Some(sg),
            source_branch: Some(sb),
            ..
        }) if name == "branch \"1\"" && sg == "my `graph`" && sb == "trunk"
    ));
    assert!(matches!(
        &script.steps()[2],
        CatalogScriptStep::Data { selector, statement, .. }
            if selector.graph.as_deref() == Some("my `graph`")
                && selector.branch.as_deref() == Some("branch \"1\"")
                && statement.contains("'CREATE GRAPH lit; MERGE BRANCH a INTO b; AT BRANCH x'")
    ));

    // Plain data statement containing catalog keywords only in strings/comments/properties/labels.
    let safe = "MATCH (n:CREATE) WHERE n.graph = 'DROP GRAPH g' RETURN n.create /* MERGE BRANCH a INTO b */ // AT BRANCH x";
    assert!(!PreparedGraphCatalogScript::contains_catalog_syntax(safe));
    let parsed_safe = PreparedGraphCatalogScript::parse(safe).expect("plain query");
    assert!(!parsed_safe.has_catalog_syntax());
}

#[test]
fn preserves_exact_offsets_for_errors_parameters_and_host_capabilities() {
    // 1. Exact offset in second statement.
    let bad = "CREATE GRAPH ok; CREATE BRANCH bad FROM";
    let err = PreparedGraphCatalogScript::parse(bad).expect_err("must reject");
    assert_eq!(err.kind, CatalogDdlErrorKind::InvalidIdentifier);
    assert_eq!(err.offset, bad.find("FROM").expect("FROM offset"));

    // 2. Parameterized AT BRANCH selector.
    let params = GqlParameters::new()
        .with_text("b", "social@what_if")
        .expect("param");
    let parameterized = PreparedGraphCatalogScript::parse_with_params(
        "MATCH (n) AT BRANCH $b AT SEQ 7 RETURN n",
        &params,
    )
    .expect("parse parameterized selector");
    assert!(matches!(
        &parameterized.steps()[0],
        CatalogScriptStep::Data { selector, .. }
            if selector.graph.as_deref() == Some("social")
                && selector.branch.as_deref() == Some("what_if")
                && selector.revision == GraphRevisionSelector::CommitSeq(7)
                && selector.consumed_parameter.as_deref() == Some("b")
    ));

    // 3. Explicit unsupported host capability filtering.
    assert_eq!(
        GqlUnsupportedConstruct::find_for_host(
            "  CREATE GRAPH g",
            GqlHostCapabilities::single_graph()
        ),
        Some(GqlUnsupportedConstruct {
            offset: 2,
            kind: GqlUnsupportedConstructKind::CreateGraph,
        })
    );
    assert_eq!(
        GqlUnsupportedConstruct::find_for_host(
            "MATCH (p) AT BRANCH b RETURN p",
            GqlHostCapabilities::single_graph()
        ),
        Some(GqlUnsupportedConstruct {
            offset: 10,
            kind: GqlUnsupportedConstructKind::BranchSelector,
        })
    );
    assert_eq!(
        GqlUnsupportedConstruct::find_for_host(
            "MATCH (p) AT BRANCH b RETURN p",
            GqlHostCapabilities::branch_selector_only()
        ),
        None
    );
    assert_eq!(
        GqlUnsupportedConstruct::find_for_host(
            "CREATE GRAPH g; CREATE BRANCH b FROM g@trunk; MERGE BRANCH g@b INTO g@trunk; DROP BRANCH g@b; DROP GRAPH g",
            GqlHostCapabilities::full_catalog()
        ),
        None
    );
}
