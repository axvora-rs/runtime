use tracing_subscriber::fmt::FormatFields;

/// Pretty event formatter that routes event fields through the configured
/// redacting field visitor before writing them.
pub(super) struct RedactedPretty {
    pub(super) include_target: bool,
}

impl<S, N> tracing_subscriber::fmt::format::FormatEvent<S, N> for RedactedPretty
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    N: for<'a> tracing_subscriber::fmt::format::FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        context: &tracing_subscriber::fmt::FmtContext<'_, S, N>,
        mut writer: tracing_subscriber::fmt::format::Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        use tracing_subscriber::fmt::time::FormatTime as _;

        let metadata = event.metadata();
        tracing_subscriber::fmt::time::SystemTime.format_time(&mut writer)?;
        if writer.has_ansi_escapes() {
            write!(
                writer,
                " \x1b[{}m{}\x1b[0m",
                level_color(metadata.level()),
                metadata.level()
            )?;
        } else {
            write!(writer, " {}", metadata.level())?;
        }
        if self.include_target {
            if writer.has_ansi_escapes() {
                write!(
                    writer,
                    " \x1b[1;{}m{}\x1b[0m:",
                    level_color(metadata.level()),
                    metadata.target()
                )?;
            } else {
                write!(writer, " {}:", metadata.target())?;
            }
        }
        writer.write_char(' ')?;
        context.format_fields(writer.by_ref(), event)?;
        writer.write_char('\n')?;

        if let (Some(file), Some(line)) = (metadata.file(), metadata.line()) {
            writeln!(writer, "    at {file}:{line}")?;
        }
        if let Some(scope) = context.event_scope() {
            for span in scope.from_root() {
                write!(
                    writer,
                    "    in {}::{}",
                    span.metadata().target(),
                    span.name()
                )?;
                if let Some(fields) = span
                    .extensions()
                    .get::<tracing_subscriber::fmt::FormattedFields<N>>()
                    && !fields.is_empty()
                {
                    write!(writer, " with {fields}")?;
                }
                writer.write_char('\n')?;
            }
        }
        writer.write_char('\n')
    }
}

fn level_color(level: &tracing::Level) -> u8 {
    match *level {
        tracing::Level::TRACE => 35,
        tracing::Level::DEBUG => 34,
        tracing::Level::INFO => 32,
        tracing::Level::WARN => 33,
        tracing::Level::ERROR => 31,
    }
}
