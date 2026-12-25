pub mod endpoint;
pub mod error;
pub mod protocol;

pub use endpoint::{
    CollectOutcome, EndpointKind, IpcServer, collect_multi_select, endpoint_name, send_request,
};
pub use error::{IpcError, IpcResult};
pub use protocol::{IpcRequest, IpcResponse, MAX_FRAME_BYTES, read_frame, write_frame};
