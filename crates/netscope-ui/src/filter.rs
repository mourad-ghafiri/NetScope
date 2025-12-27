//! Packet filtering and query language.

use netscope_core::Packet;

/// Sort column for packet list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortColumn {
    #[default]
    No,
    Time,
    Source,
    Destination,
    Port,
    Protocol,
    Length,
    Info,
}

/// Sort direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortDirection {
    #[default]
    None,       // No sorting (original order)
    Ascending,
    Descending,
}

impl SortDirection {
    /// Cycle through: None -> Ascending -> Descending -> None
    pub fn cycle(&self) -> Self {
        match self {
            SortDirection::None => SortDirection::Ascending,
            SortDirection::Ascending => SortDirection::Descending,
            SortDirection::Descending => SortDirection::None,
        }
    }
    
    pub fn toggle(&self) -> Self {
        self.cycle()
    }
}

/// Filter evaluation result.
#[derive(Debug, Clone)]
pub enum FilterResult {
    Match,
    NoMatch,
}

/// Trait for packet filters.
pub trait PacketFilter: Send + Sync {
    fn matches(&self, packet: &Packet) -> FilterResult;
}

/// Comparison operators.
#[derive(Debug, Clone, PartialEq)]
pub enum Operator {
    Eq,       // ==
    NotEq,    // !=
    Gt,       // >
    Lt,       // <
    Gte,      // >=
    Lte,      // <=
    Contains, // contains
}

/// Query field types.
#[derive(Debug, Clone, PartialEq)]
pub enum Field {
    Protocol,
    Source,
    Destination,
    Ip,       // matches either src or dst IP
    Length,
    Info,
    // Port-specific  
    SrcPort,
    DstPort,
    Port, // matches either src or dst port
}

/// Value types for comparisons.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    String(String),
    Number(i64),
    IpAddress(String),
}

/// Query expression AST.
#[derive(Debug, Clone)]
pub enum Expr {
    Comparison(Field, Operator, Value),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
}

/// Filter based on query expression.
pub struct QueryFilter {
    expr: Expr,
}

impl QueryFilter {
    pub fn new(query: &str) -> Result<Self, String> {
        let expr = parse_query(query)?;
        Ok(Self { expr })
    }

    fn evaluate(&self, packet: &Packet, expr: &Expr) -> bool {
        match expr {
            Expr::Comparison(field, op, value) => {
                self.compare_field(packet, field, op, value)
            }
            Expr::And(left, right) => {
                self.evaluate(packet, left) && self.evaluate(packet, right)
            }
            Expr::Or(left, right) => {
                self.evaluate(packet, left) || self.evaluate(packet, right)
            }
            Expr::Not(inner) => {
                !self.evaluate(packet, inner)
            }
        }
    }

    fn compare_field(&self, packet: &Packet, field: &Field, op: &Operator, value: &Value) -> bool {
        // Special case: port field with number should match either src or dst
        if *field == Field::Port {
            if let (Operator::Eq, Value::Number(n)) = (op, value) {
                return self.matches_port(packet, *n);
            }
            if let (Operator::NotEq, Value::Number(n)) = (op, value) {
                return !self.matches_port(packet, *n);
            }
        }
        
        // Special case: ip field matches either source or destination
        if *field == Field::Ip {
            let src = &packet.summary.source;
            let dst = &packet.summary.destination;
            match (op, value) {
                (Operator::Eq, Value::IpAddress(ip)) | (Operator::Eq, Value::String(ip)) => {
                    return src == ip || dst == ip;
                }
                (Operator::NotEq, Value::IpAddress(ip)) | (Operator::NotEq, Value::String(ip)) => {
                    return src != ip && dst != ip;
                }
                (Operator::Contains, Value::IpAddress(ip)) | (Operator::Contains, Value::String(ip)) => {
                    return src.contains(ip.as_str()) || dst.contains(ip.as_str());
                }
                _ => {}
            }
        }
        
        let field_value = self.get_field_value(packet, field);
        
        match (op, value) {
            (Operator::Eq, Value::String(s)) => field_value.eq_ignore_ascii_case(s),
            (Operator::NotEq, Value::String(s)) => !field_value.eq_ignore_ascii_case(s),
            (Operator::Contains, Value::String(s)) => {
                field_value.to_lowercase().contains(&s.to_lowercase())
            }
            (Operator::Eq, Value::Number(n)) => {
                field_value.parse::<i64>().map(|v| v == *n).unwrap_or(false)
            }
            (Operator::NotEq, Value::Number(n)) => {
                field_value.parse::<i64>().map(|v| v != *n).unwrap_or(true)
            }
            (Operator::Gt, Value::Number(n)) => {
                field_value.parse::<i64>().map(|v| v > *n).unwrap_or(false)
            }
            (Operator::Lt, Value::Number(n)) => {
                field_value.parse::<i64>().map(|v| v < *n).unwrap_or(false)
            }
            (Operator::Gte, Value::Number(n)) => {
                field_value.parse::<i64>().map(|v| v >= *n).unwrap_or(false)
            }
            (Operator::Lte, Value::Number(n)) => {
                field_value.parse::<i64>().map(|v| v <= *n).unwrap_or(false)
            }
            (Operator::Eq, Value::IpAddress(ip)) => field_value == *ip,
            (Operator::NotEq, Value::IpAddress(ip)) => field_value != *ip,
            (Operator::Contains, Value::IpAddress(ip)) => field_value.contains(ip.as_str()),
            _ => false,
        }
    }

    fn get_field_value(&self, packet: &Packet, field: &Field) -> String {
        match field {
            Field::Protocol => packet.summary.protocol.clone(),
            Field::Source => packet.summary.source.clone(),
            Field::Destination => packet.summary.destination.clone(),
            Field::Ip => format!("{} {}", packet.summary.source, packet.summary.destination),
            Field::Length => packet.length.to_string(),
            Field::Info => packet.summary.info.clone(),
            Field::Port => {
                // Return both ports for matching either
                packet.summary.port.clone()
            }
            Field::SrcPort => {
                // Extract source port from "src -> dst" format
                if let Some(arrow_pos) = packet.summary.port.find(" -> ") {
                    packet.summary.port[..arrow_pos].trim().to_string()
                } else {
                    String::new()
                }
            }
            Field::DstPort => {
                // Extract destination port from "src -> dst" format
                if let Some(arrow_pos) = packet.summary.port.find(" -> ") {
                    packet.summary.port[arrow_pos + 4..].trim().to_string()
                } else {
                    String::new()
                }
            }
        }
    }
    
    /// Special port matching: check if a port value matches src or dst
    fn matches_port(&self, packet: &Packet, port: i64) -> bool {
        let port_str = packet.summary.port.as_str();
        if let Some(arrow_pos) = port_str.find(" -> ") {
            let src = port_str[..arrow_pos].trim().parse::<i64>().unwrap_or(-1);
            let dst = port_str[arrow_pos + 4..].trim().parse::<i64>().unwrap_or(-1);
            src == port || dst == port
        } else {
            false
        }
    }
}

impl PacketFilter for QueryFilter {
    fn matches(&self, packet: &Packet) -> FilterResult {
        if self.evaluate(packet, &self.expr) {
            FilterResult::Match
        } else {
            FilterResult::NoMatch
        }
    }
}

/// Parse a query string into an expression.
fn parse_query(query: &str) -> Result<Expr, String> {
    let query = query.trim();
    if query.is_empty() {
        return Err("Empty query".to_string());
    }
    
    // Simple parser: handle && and || at top level
    if let Some(pos) = find_logical_op(query, "||") {
        let left = parse_query(&query[..pos])?;
        let right = parse_query(&query[pos + 2..])?;
        return Ok(Expr::Or(Box::new(left), Box::new(right)));
    }
    
    if let Some(pos) = find_logical_op(query, "&&") {
        let left = parse_query(&query[..pos])?;
        let right = parse_query(&query[pos + 2..])?;
        return Ok(Expr::And(Box::new(left), Box::new(right)));
    }
    
    // Handle NOT
    if query.starts_with('!') {
        let inner = parse_query(&query[1..])?;
        return Ok(Expr::Not(Box::new(inner)));
    }
    
    // Handle parentheses
    if query.starts_with('(') && query.ends_with(')') {
        return parse_query(&query[1..query.len()-1]);
    }
    
    // Parse comparison
    parse_comparison(query)
}

fn find_logical_op(query: &str, op: &str) -> Option<usize> {
    let mut depth = 0;
    let bytes = query.as_bytes();
    let op_bytes = op.as_bytes();
    
    for i in 0..bytes.len() {
        if bytes[i] == b'(' { depth += 1; }
        else if bytes[i] == b')' { depth -= 1; }
        else if depth == 0 && i + op.len() <= bytes.len() {
            if &bytes[i..i + op.len()] == op_bytes {
                return Some(i);
            }
        }
    }
    None
}

fn parse_comparison(query: &str) -> Result<Expr, String> {
    let query = query.trim();
    
    // Find operator
    let operators = [
        ("==", Operator::Eq),
        ("!=", Operator::NotEq),
        (">=", Operator::Gte),
        ("<=", Operator::Lte),
        (">", Operator::Gt),
        ("<", Operator::Lt),
        (" contains ", Operator::Contains),
    ];
    
    for (op_str, op) in operators {
        if let Some(pos) = query.find(op_str) {
            let field_str = query[..pos].trim();
            let value_str = query[pos + op_str.len()..].trim();
            
            let field = parse_field(field_str)?;
            let value = parse_value(value_str);
            
            return Ok(Expr::Comparison(field, op, value));
        }
    }
    
    // Simple protocol shorthand: just "tcp" means protocol == tcp
    let field = parse_field(query);
    if field.is_ok() {
        return Ok(Expr::Comparison(
            Field::Protocol,
            Operator::Eq,
            Value::String(query.to_uppercase()),
        ));
    }
    
    Err(format!("Invalid comparison: {}", query))
}

fn parse_field(field: &str) -> Result<Field, String> {
    match field.to_lowercase().as_str() {
        "protocol" | "proto" => Ok(Field::Protocol),
        "src" | "source" | "ip.src" | "ip.source" => Ok(Field::Source),
        "dst" | "destination" | "dest" | "ip.dst" | "ip.dest" | "ip.destination" => Ok(Field::Destination),
        "ip" | "addr" | "address" | "host" | "ip.addr" | "ip.address" => Ok(Field::Ip),
        "len" | "length" => Ok(Field::Length),
        "info" => Ok(Field::Info),
        "port" | "tcp.port" | "udp.port" => Ok(Field::Port),
        "srcport" | "tcp.srcport" | "udp.srcport" | "sport" | "ip.srcport" | "ip.sport" => Ok(Field::SrcPort),
        "dstport" | "tcp.dstport" | "udp.dstport" | "dport" | "ip.dstport" | "ip.dport" => Ok(Field::DstPort),
        _ => Err(format!("Unknown field: {}", field)),
    }
}

fn parse_value(value: &str) -> Value {
    let value = value.trim().trim_matches('"').trim_matches('\'');
    
    // Try parsing as number
    if let Ok(n) = value.parse::<i64>() {
        return Value::Number(n);
    }
    
    // Check if it looks like an IP address
    if value.contains('.') && value.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return Value::IpAddress(value.to_string());
    }
    
    Value::String(value.to_string())
}
