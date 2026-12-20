//! New4 gRPC contracts. Module nesting mirrors the proto packages so cross-package
//! references (`super::super::common::v1::...`) resolve.

pub mod new4 {
    pub mod common {
        pub mod v1 {
            tonic::include_proto!("new4.common.v1");
        }
    }
    pub mod receipt {
        pub mod v1 {
            tonic::include_proto!("new4.receipt.v1");
        }
    }
    pub mod fabric {
        pub mod v1 {
            tonic::include_proto!("new4.fabric.v1");
        }
    }
    pub mod heartbeat {
        pub mod v1 {
            tonic::include_proto!("new4.heartbeat.v1");
        }
    }
    pub mod model {
        pub mod v1 {
            tonic::include_proto!("new4.model.v1");
        }
    }
}

/// Encoded FileDescriptorSet of every New4 proto, for gRPC reflection on dev/tailnet builds.
pub const FILE_DESCRIPTOR_SET: &[u8] = tonic::include_file_descriptor_set!("new4_descriptor");

#[cfg(test)]
mod tests {
    use super::new4::{common::v1::RefusalReason, heartbeat::v1::ReportRequest, receipt::v1::Receipt};
    use prost::Message;

    #[test]
    fn receipt_roundtrip_keeps_canonical_json() {
        let r = Receipt {
            canonical_json: r#"{"seq":1,"previous":"00"}"#.into(),
            seq: 1,
            ..Default::default()
        };
        let back = Receipt::decode(r.encode_to_vec().as_slice()).unwrap();
        assert_eq!(back.canonical_json, r.canonical_json);
    }

    #[test]
    fn refusal_codes_map_to_realmdoor_strings() {
        assert_eq!(RefusalReason::WrongRealm.as_str_name(), "REFUSAL_REASON_WRONG_REALM");
        assert_eq!(RefusalReason::try_from(7).unwrap(), RefusalReason::IdConflict);
    }

    #[test]
    fn cross_package_import_resolves() {
        let req = ReportRequest { node: Some(Default::default()), ..Default::default() };
        assert!(req.node.is_some());
    }

    #[test]
    fn descriptor_set_present() {
        assert!(!super::FILE_DESCRIPTOR_SET.is_empty());
    }
}
