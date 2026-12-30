#[derive(thiserror::Error, Debug)]
#[error("")]
pub struct CompositeError {
    pub errors: Vec<anyhow::Error>,
}
