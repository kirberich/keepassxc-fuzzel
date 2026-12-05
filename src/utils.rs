pub fn strip_newlines(text: &str) -> String {
    text.replace(['\n', '\r'], " ")
}
