//! The demo agent plus the HTTP contract every gateway architecture has to satisfy.
pub mod agent;
pub mod suite;

pub use axum::Router;
pub use tonic::transport::Channel;
