use fgdb_beacon::read::{Projection, ReadOptions, Search, VectorEncoding};
use fgdb_beacon::{
    BeaconError, DistanceMetric, ExactHybridQuery, ExactRrfProfile, HnswConfig, IndexConfig,
    TextMatch, VectorSearch, WorkBudget, WorkControl,
};
use fgdb_types::{CanonicalF64, CanonicalPropertyValue, CanonicalScalar, VId};

fn config() -> IndexConfig {
    IndexConfig {
        vector: Some(HnswConfig::new(2, DistanceMetric::SquaredEuclidean)),
        ..IndexConfig::default()
    }
}
fn projection() -> Projection<u8> {
    Projection {
        text: Some(0),
        vector: vec![1, 2],
        encoding: VectorEncoding::Coordinates,
    }
}
fn budget() -> WorkBudget {
    WorkBudget::new(1_000_000)
}
fn text(value: &str) -> CanonicalScalar {
    CanonicalScalar::ucs_basic_text(value).unwrap()
}

#[test]
fn scalar_coordinates_keep_order_and_do_not_invent_missing_modalities() {
    let props = [
        text("search this"),
        CanonicalScalar::Int(7),
        CanonicalScalar::Float(CanonicalF64::new(0.5)),
    ]
    .map(CanonicalPropertyValue::from);
    let p = Projection {
        text: Some(0_u8),
        vector: vec![2, 1],
        encoding: VectorEncoding::Coordinates,
    };
    let row = p
        .project(
            VId(8),
            &config(),
            |k| props.get(usize::from(k)),
            &mut budget(),
        )
        .unwrap();
    assert_eq!(row.id, VId(8));
    assert_eq!(row.text.as_deref(), Some("search this"));
    assert_eq!(row.vector, Some(vec![0.5, 7.0]));
    let row = p
        .project(
            VId(8),
            &config(),
            |k| (k != 1).then(|| &props[usize::from(k)]),
            &mut budget(),
        )
        .unwrap();
    assert_eq!(row.vector, None);
    assert_eq!(row.text.as_deref(), Some("search this"));
    let row = p
        .project(VId(8), &config(), |_| None, &mut budget())
        .unwrap();
    assert!(row.vector.is_none() && row.text.is_none());
}

#[test]
fn exact_f32_admission_rejects_rounding_nonfinite_and_wrong_scalar_types() {
    let mut c = config();
    c.text = None;
    c.vector.as_mut().unwrap().dimensions = 1;
    let p = Projection {
        text: None,
        vector: vec![1_u8],
        encoding: VectorEncoding::Coordinates,
    };
    for value in [
        CanonicalScalar::Int(i64::MAX),
        CanonicalScalar::Int(16_777_217),
        CanonicalScalar::Float(CanonicalF64::new(0.1)),
        CanonicalScalar::Float(CanonicalF64::new(f64::NAN)),
        CanonicalScalar::Float(CanonicalF64::new(f64::INFINITY)),
        CanonicalScalar::Float(CanonicalF64::new(f64::MAX)),
        text("1"),
    ]
    .map(CanonicalPropertyValue::from)
    {
        assert!(matches!(
            p.project(VId(1), &c, |_| Some(&value), &mut budget()),
            Err(BeaconError::InvalidQuery(_))
        ));
    }
    for value in [
        CanonicalScalar::Int(i64::MIN),
        CanonicalScalar::Int(16_777_216),
        CanonicalScalar::Float(CanonicalF64::new(f64::from(f32::from_bits(1)))),
        CanonicalScalar::Float(CanonicalF64::new(f64::from(f32::MAX))),
    ]
    .map(CanonicalPropertyValue::from)
    {
        assert!(
            p.project(VId(1), &c, |_| Some(&value), &mut budget())
                .is_ok()
        );
    }
}

#[test]
fn an_incomplete_vector_does_not_validate_the_other_coordinates() {
    let p = projection();
    let props = [
        text("visible"),
        CanonicalScalar::Float(CanonicalF64::new(f64::NAN)),
        CanonicalScalar::Null,
    ]
    .map(CanonicalPropertyValue::from);
    let row = p
        .project(
            VId(1),
            &config(),
            |k| props.get(usize::from(k)),
            &mut budget(),
        )
        .unwrap();
    assert_eq!(row.vector, None);
    assert_eq!(row.text.as_deref(), Some("visible"));
    // A resolver which masks the key has exactly the same absence semantics.
    let row = p
        .project(
            VId(1),
            &config(),
            |k| (k != 2).then(|| &props[usize::from(k)]),
            &mut budget(),
        )
        .unwrap();
    assert_eq!(row.vector, None);
}

#[test]
fn unused_lanes_are_not_validated_or_resolved() {
    let mut options: ReadOptions<u8, u8> = ReadOptions::text(0);
    options.projection.vector = vec![1, 2];
    options.index.vector = Some(HnswConfig::new(0, DistanceMetric::Cosine));
    let query = Search::Text {
        query: "x",
        k: 1,
        mode: TextMatch::Any,
    };
    let config = options.config_for(query).unwrap();
    let value = CanonicalPropertyValue::from(text("x"));
    let row = options
        .projection
        .project(
            VId(1),
            &config,
            |key| {
                assert_eq!(key, 0, "unused vector was resolved");
                Some(&value)
            },
            &mut budget(),
        )
        .unwrap();
    assert_eq!(row.vector, None);
    let hybrid = Search::Hybrid(ExactHybridQuery {
        vector: &[f32::NAN],
        text: "x",
        boolean_text: None,
        k: 1,
        vector_candidates: 50,
        text_candidates: 1,
        vector_mode: VectorSearch::Approximate { ef_search: 0 },
        text_mode: TextMatch::Any,
        profile: ExactRrfProfile::new(60, 0, 1).unwrap(),
    });
    hybrid
        .validate(&options.config_for(hybrid).unwrap(), &mut budget())
        .unwrap();
}

#[test]
fn projection_and_result_limits_refuse_instead_of_truncating() {
    let mut options: ReadOptions<u8, u8> = ReadOptions::text(0);
    options.policy.max_result_rows = 1;
    assert!(matches!(
        options.config_for(Search::Text {
            query: "x",
            k: 2,
            mode: TextMatch::Any
        }),
        Err(BeaconError::ResourceLimit {
            resource: "result rows",
            limit: 1
        })
    ));
    let value = CanonicalPropertyValue::from(text("12345"));
    options.index.max_text_bytes = 4;
    assert!(matches!(
        options
            .projection
            .project(VId(1), &options.index, |_| Some(&value), &mut budget()),
        Err(BeaconError::ResourceLimit {
            resource: "staged text bytes",
            limit: 4
        })
    ));
    let mut c = config();
    c.max_vector_values = 1;
    assert!(matches!(
        projection().project(VId(1), &c, |_| None, &mut budget()),
        Err(BeaconError::ResourceLimit {
            resource: "staged vector values",
            limit: 1
        })
    ));
}

#[derive(Default)]
struct Count(usize);
impl WorkControl for Count {
    fn charge(&mut self, units: usize) -> Result<(), BeaconError> {
        self.0 += units;
        Ok(())
    }
}

#[test]
fn exact_projection_budget_succeeds_but_every_shorter_allowance_refuses() {
    let props = [
        text("red blue"),
        CanonicalScalar::Int(3),
        CanonicalScalar::Int(4),
    ]
    .map(CanonicalPropertyValue::from);
    let p = projection();
    let mut count = Count::default();
    p.project(VId(1), &config(), |k| props.get(usize::from(k)), &mut count)
        .unwrap();
    for units in 0..count.0 {
        assert!(matches!(
            p.project(
                VId(1),
                &config(),
                |k| props.get(usize::from(k)),
                &mut WorkBudget::new(units)
            ),
            Err(BeaconError::WorkBudgetExceeded)
        ));
    }
    p.project(
        VId(1),
        &config(),
        |k| props.get(usize::from(k)),
        &mut WorkBudget::new(count.0),
    )
    .unwrap();
}

/// An embedding stored as ONE byte-string property: exactly `dimensions`
/// little-endian binary32 values. Absent stays absent; a wrong length, a
/// non-finite coordinate or a non-byte value refuses rather than padding,
/// truncating or rounding.
#[test]
fn packed_f32_vectors_decode_exactly_or_refuse() {
    let packed = |values: &[f32]| {
        let bytes: Vec<u8> = values.iter().flat_map(|v| v.to_le_bytes()).collect();
        CanonicalScalar::bytes(bytes).unwrap()
    };
    let mut c = config();
    c.text = None;
    c.vector.as_mut().unwrap().dimensions = 3;
    let p = Projection {
        text: None,
        vector: vec![0_u8],
        encoding: VectorEncoding::PackedF32Le,
    };
    assert!(p.fits(3) && p.fits(768) && !p.fits(0));
    let stored = CanonicalPropertyValue::from(packed(&[0.25, -1.5, 3.0e-3]));
    let row = p
        .project(VId(1), &c, |_| Some(&stored), &mut budget())
        .unwrap();
    assert_eq!(row.vector, Some(vec![0.25, -1.5, 3.0e-3]));
    let row = p.project(VId(1), &c, |_| None, &mut budget()).unwrap();
    assert_eq!(row.vector, None);
    for refused in [
        packed(&[0.25, -1.5]),
        packed(&[0.25, -1.5, 3.0, 4.0]),
        packed(&[0.25, f32::NAN, 1.0]),
        packed(&[f32::INFINITY, 0.0, 1.0]),
        CanonicalScalar::Float(CanonicalF64::new(0.5)),
        text("not a vector"),
    ]
    .map(CanonicalPropertyValue::from)
    {
        assert!(
            p.project(VId(1), &c, |_| Some(&refused), &mut budget())
                .is_err()
        );
    }
    // Two keys cannot be one packed vector.
    let two = Projection {
        text: None,
        vector: vec![0_u8, 1],
        encoding: VectorEncoding::PackedF32Le,
    };
    assert!(!two.fits(3));
    // A packed projection searches like the coordinate form of the same
    // values: the end-to-end read path agrees with the per-key layout.
    let mut options = ReadOptions::<u8, u8>::text(0);
    options.projection = Projection {
        text: None,
        vector: vec![0],
        encoding: VectorEncoding::PackedF32Le,
    };
    options.index = IndexConfig {
        vector: Some(HnswConfig::new(3, DistanceMetric::SquaredEuclidean)),
        text: None,
        ..IndexConfig::default()
    };
    let query = [0.25_f32, -1.5, 0.0];
    assert!(
        options
            .config_for(Search::Vector {
                query: &query,
                k: 1,
                mode: VectorSearch::Exact,
            })
            .is_ok()
    );
}

mod numeric_lists {
    use fgdb_beacon::read::{Projection, VectorEncoding};
    use fgdb_beacon::{
        BeaconError, DistanceMetric, HnswConfig, IndexConfig, WorkBudget, WorkControl,
    };
    use fgdb_types::{
        CanonicalDecimal, CanonicalF64, CanonicalList, CanonicalMap, CanonicalPropertyValue,
        CanonicalScalar, VId,
    };

    fn list(values: Vec<CanonicalPropertyValue>) -> CanonicalPropertyValue {
        CanonicalPropertyValue::List(CanonicalList::try_new(values).unwrap())
    }

    fn float(value: f64) -> CanonicalPropertyValue {
        CanonicalScalar::Float(CanonicalF64::new(value)).into()
    }

    fn config(dimensions: usize) -> IndexConfig {
        IndexConfig {
            text: None,
            vector: Some(HnswConfig::new(
                dimensions,
                DistanceMetric::SquaredEuclidean,
            )),
            ..IndexConfig::default()
        }
    }

    fn projection() -> Projection<u8> {
        Projection {
            text: None,
            vector: vec![1],
            encoding: VectorEncoding::ListRoundedF32,
        }
    }

    #[test]
    fn numeric_lists_share_once_rounded_coordinates_without_changing_storage() {
        let values = vec![
            float(0.1),
            CanonicalScalar::Int(16_777_219).into(),
            CanonicalScalar::Decimal(
                CanonicalDecimal::from_coefficient(1_000_000_059_604_644_776).unwrap(),
            )
            .into(),
            float(f64::from(f32::from_bits(1))),
            float(-f64::from_bits(1)),
        ];
        let stored = list(values.clone());
        let original = stored.clone();
        let config = config(values.len());
        let actual = projection()
            .project(
                VId(7),
                &config,
                |_| Some(&stored),
                &mut WorkBudget::new(1_000),
            )
            .unwrap();
        let vector = actual.vector.unwrap();
        assert_eq!(actual.id, VId(7));
        assert_eq!(
            vector
                .iter()
                .map(|value| value.to_bits())
                .collect::<Vec<_>>(),
            [0x3dcc_cccd, 0x4b80_0002, 0x3f80_0001, 1, 0x8000_0000]
        );
        let coordinates = Projection {
            text: None,
            vector: (0..values.len()).collect(),
            encoding: VectorEncoding::CoordinatesRoundedF32,
        }
        .project(
            VId(7),
            &config,
            |key| values.get(key),
            &mut WorkBudget::new(1_000),
        )
        .unwrap();
        assert_eq!(coordinates.vector, Some(vector));
        assert_eq!(stored, original);
        assert_eq!(
            VectorEncoding::default(),
            VectorEncoding::CoordinatesRoundedF32
        );
    }

    #[test]
    fn a_present_list_refuses_wrong_shape_cells_and_nonfinite_values() {
        let mut refused = vec![
            list(vec![]),
            list(vec![float(1.0)]),
            list(vec![float(1.0), float(2.0), float(3.0)]),
            float(1.0),
            CanonicalScalar::bytes(vec![0; 8]).unwrap().into(),
            CanonicalPropertyValue::Map(CanonicalMap::try_new(vec![]).unwrap()),
        ];
        for bad_cell in [
            CanonicalScalar::Null.into(),
            CanonicalScalar::Bool(true).into(),
            CanonicalScalar::ucs_basic_text("1").unwrap().into(),
            float(f64::MAX),
            float(f64::INFINITY),
            float(f64::NEG_INFINITY),
            float(f64::NAN),
            list(vec![float(1.0)]),
            CanonicalPropertyValue::Map(CanonicalMap::try_new(vec![]).unwrap()),
        ] {
            refused.push(list(vec![float(1.0), bad_cell]));
        }
        for value in refused {
            assert!(matches!(
                projection().project(
                    VId(1),
                    &config(2),
                    |_| Some(&value),
                    &mut WorkBudget::new(1_000)
                ),
                Err(BeaconError::InvalidQuery(_))
            ));
        }
        let mut wrong_keys = projection();
        assert!(wrong_keys.fits(2));
        assert!(!wrong_keys.fits(0));
        wrong_keys.vector.clear();
        assert!(!wrong_keys.fits(2));
        wrong_keys.vector = vec![1, 2];
        assert!(!wrong_keys.fits(2));
    }

    #[test]
    fn absent_masked_and_disabled_list_lanes_do_not_decode_hidden_values() {
        let null = CanonicalScalar::Null.into();
        for value in [None, Some(&null)] {
            assert_eq!(
                projection()
                    .project(VId(1), &config(2), |_| value, &mut WorkBudget::new(100))
                    .unwrap()
                    .vector,
                None
            );
        }
        let visible = CanonicalScalar::ucs_basic_text("graph").unwrap().into();
        let malformed = list(vec![float(f64::MAX)]);
        let properties = [visible, malformed];
        let mut projection = projection();
        projection.text = Some(0);
        let mut both = config(2);
        both.text = IndexConfig::default().text;
        let masked = projection
            .project(
                VId(1),
                &both,
                |key| (key == 0).then(|| &properties[usize::from(key)]),
                &mut WorkBudget::new(100),
            )
            .unwrap();
        assert_eq!(masked.text.as_deref(), Some("graph"));
        assert_eq!(masked.vector, None);

        both.vector = None;
        projection.vector = vec![1, 2];
        let disabled = projection
            .project(
                VId(1),
                &both,
                |key| {
                    assert_eq!(key, 0, "disabled vector property was resolved");
                    Some(&properties[0])
                },
                &mut WorkBudget::new(100),
            )
            .unwrap();
        assert_eq!(disabled.id, masked.id);
        assert_eq!(disabled.text, masked.text);
        assert_eq!(disabled.vector, masked.vector);
    }

    #[derive(Default)]
    struct Count {
        units: usize,
        calls: usize,
    }

    impl WorkControl for Count {
        fn charge(&mut self, units: usize) -> Result<(), BeaconError> {
            self.units += units;
            self.calls += 1;
            Ok(())
        }
    }

    struct RefuseAt(usize);

    impl WorkControl for RefuseAt {
        fn charge(&mut self, _: usize) -> Result<(), BeaconError> {
            if self.0 == 0 {
                return Err(BeaconError::WorkBudgetExceeded);
            }
            self.0 -= 1;
            Ok(())
        }
    }

    #[test]
    fn list_projection_retains_dimension_work_and_every_interruption_boundary() {
        let value = list(vec![
            float(0.1),
            CanonicalScalar::Decimal(
                CanonicalDecimal::from_coefficient(200_000_000_000_000_000).unwrap(),
            )
            .into(),
        ]);
        let config = config(2);
        let projection = projection();
        let mut count = Count::default();
        let expected = projection
            .project(VId(1), &config, |_| Some(&value), &mut count)
            .unwrap();
        for units in 0..count.units {
            assert!(matches!(
                projection.project(
                    VId(1),
                    &config,
                    |_| Some(&value),
                    &mut WorkBudget::new(units)
                ),
                Err(BeaconError::WorkBudgetExceeded)
            ));
        }
        let exact = projection
            .project(
                VId(1),
                &config,
                |_| Some(&value),
                &mut WorkBudget::new(count.units),
            )
            .unwrap();
        assert_eq!(exact.id, expected.id);
        assert_eq!(exact.text, expected.text);
        assert_eq!(exact.vector, expected.vector);
        for stop in 0..count.calls {
            assert!(matches!(
                projection.project(VId(1), &config, |_| Some(&value), &mut RefuseAt(stop)),
                Err(BeaconError::WorkBudgetExceeded)
            ));
        }
        let mut limited = config;
        limited.max_vector_values = 1;
        assert!(matches!(
            projection.project(
                VId(1),
                &limited,
                |_| panic!("resource refusal must precede property access"),
                &mut WorkBudget::new(100)
            ),
            Err(BeaconError::ResourceLimit {
                resource: "staged vector values",
                limit: 1
            })
        ));
    }
}
