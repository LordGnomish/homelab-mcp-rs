//! The only place that reads the body of an HTTP answer from an upstream.

/// Read the body of an upstream answer as text.
pub async fn read_text(resp: reqwest::Response) -> Result<String, reqwest::Error> {
    resp.text().await
}
