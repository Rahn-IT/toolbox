#[derive(Default)]
pub(super) struct Secret(String);

impl Secret {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn set(&mut self, value: String) {
        self.0 = value;
    }

    pub fn clear(&mut self) {
        self.0 = String::new();
    }
}
