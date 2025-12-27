//! MQTT Protocol Dissector

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

#[derive(Default)]
pub struct MqttPlugin;

crate::register_plugin!(MqttPlugin);

impl ProtocolPlugin for MqttPlugin {
    fn name(&self) -> &'static str { "MQTT" }
    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("MQTT") { return data.len() >= 2; }
        ctx.has_any_port(&[1883, 8883]) && data.len() >= 2
    }
    fn theme(&self) -> ProtocolTheme { ProtocolTheme::new((1.0, 0.8, 0.6), (0.5, 0.25, 0.05, 0.3)) }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 2 { return None; }
        let mut fields = HashMap::new();

        let packet_type = (data[0] >> 4) & 0x0F;
        let type_name = match packet_type {
            1 => "CONNECT", 2 => "CONNACK", 3 => "PUBLISH", 4 => "PUBACK",
            5 => "PUBREC", 6 => "PUBREL", 7 => "PUBCOMP", 8 => "SUBSCRIBE",
            9 => "SUBACK", 10 => "UNSUBSCRIBE", 11 => "UNSUBACK",
            12 => "PINGREQ", 13 => "PINGRESP", 14 => "DISCONNECT", _ => "Unknown"
        };
        
        fields.insert("packet_type".to_string(), FieldValue::Number(packet_type as i64));
        fields.insert("packet_type_name".to_string(), FieldValue::String(type_name.to_string()));
        fields.insert("type".to_string(), FieldValue::String(type_name.to_string()));

        Some(DissectResult { protocol: "MQTT".to_string(), fields, next_protocol: None, next_offset: None, theme: None })
    }
}
