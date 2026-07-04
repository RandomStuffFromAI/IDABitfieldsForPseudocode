#include <hexrays.hpp>
#include <moves.hpp>
#include <diskio.hpp>
#include <fpro.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <string>
#include <vector>

namespace
{
constexpr char PLUGIN_NAME[] = "IDABitfieldsForPseudocode";
constexpr char LOG_FILENAME[] = "IDABitfieldsForPseudocode_runtime.log";

void debug_log(const char *format, ...)
{
  char log_path[QMAXPATH];
  qmakepath(log_path, sizeof(log_path), get_user_idadir(), LOG_FILENAME, nullptr);
  FILE *file = qfopen(log_path, "a");
  if ( file == nullptr )
    return;

  qstring message;
  va_list args;
  va_start(args, format);
  message.vsprnt(format, args);
  va_end(args);
  qfprintf(
    file,
    "[%u.%06u] %s\n",
    get_secs(qtime64()),
    get_usecs(qtime64()),
    message.c_str());
  qfclose(file);
}

bool is_identifier_start(char c)
{
  return std::isalpha(uchar(c)) != 0 || c == '_';
}

bool is_identifier_char(char c)
{
  return std::isalnum(uchar(c)) != 0 || c == '_';
}

int single_bit_index(uint64 mask)
{
  if ( mask == 0 || !is_pow2(mask) )
    return -1;
  int index = 0;
  while ( (mask & 1) == 0 )
  {
    mask >>= 1;
    ++index;
  }
  return index;
}

void skip_spaces(const std::string &text, size_t *cursor)
{
  while ( *cursor < text.size()
       && std::isspace(uchar(text[*cursor])) != 0 )
  {
    ++*cursor;
  }
}

bool parse_integer_literal(
      const std::string &text,
      size_t *cursor,
      uint64 *value)
{
  skip_spaces(text, cursor);
  const size_t begin = *cursor;
  if ( *cursor + 2 <= text.size()
    && text[*cursor] == '0'
    && (text[*cursor + 1] == 'x' || text[*cursor + 1] == 'X') )
  {
    *cursor += 2;
    while ( *cursor < text.size()
         && std::isxdigit(uchar(text[*cursor])) != 0 )
    {
      ++*cursor;
    }
  }
  else
  {
    while ( *cursor < text.size()
         && std::isdigit(uchar(text[*cursor])) != 0 )
    {
      ++*cursor;
    }
  }
  if ( *cursor == begin || (*cursor == begin + 2 && text[begin] == '0') )
    return false;

  const std::string number = text.substr(begin, *cursor - begin);
  *value = ::strtoull(number.c_str(), nullptr, 0);
  while ( *cursor < text.size()
       && (text[*cursor] == 'u' || text[*cursor] == 'U'
        || text[*cursor] == 'l' || text[*cursor] == 'L') )
  {
    ++*cursor;
  }
  return true;
}

bool parse_cast_prefix(const std::string &text, size_t *cursor)
{
  const size_t saved = *cursor;
  if ( *cursor >= text.size() || text[*cursor] != '(' )
    return true;

  size_t probe = *cursor + 1;
  int depth = 1;
  bool saw_star = false;
  while ( probe < text.size() && depth > 0 )
  {
    if ( text[probe] == '(' )
      ++depth;
    else if ( text[probe] == ')' )
      --depth;
    else if ( text[probe] == '*' )
      saw_star = true;
    ++probe;
  }
  if ( depth != 0 || !saw_star )
  {
    *cursor = saved;
    return true;
  }

  size_t after = probe;
  skip_spaces(text, &after);
  if ( after >= text.size() || !is_identifier_start(text[after]) )
  {
    *cursor = saved;
    return true;
  }
  *cursor = after;
  return true;
}

struct bit_test_match_t
{
  size_t start = 0;
  size_t end = 0;
  size_t base_start = 0;
  size_t base_end = 0;
  qstring base_expr;
  qstring root_variable;
  qvector<qstring> member_path;
  uint64 byte_offset = 0;
  uint64 mask = 0;
};

struct byte_load_match_t
{
  qstring temp;
  int line_number = -1;
  size_t base_start = 0;
  size_t base_end = 0;
  qstring base_expr;
  qstring root_variable;
  qvector<qstring> member_path;
  uint64 byte_offset = 0;
};

struct byte_store_match_t
{
  size_t start = 0;
  size_t end = 0;
  size_t base_start = 0;
  size_t base_end = 0;
  qstring base_expr;
  qstring root_variable;
  qvector<qstring> member_path;
  uint64 byte_offset = 0;
  qstring source_temp;
};

struct packed_assignment_t
{
  qstring target_temp;
  qstring source_expr;
  uint64 shift = 0;
  int line_number = -1;
};

struct bitfield_flow_state_t
{
  qvector<byte_load_match_t> loads;
  qvector<packed_assignment_t> packed_assignments;
  qvector<int> lines_to_delete;
};

struct bitfield_info_t
{
  qstring member_name;
  qstring type_text;
  uint64 bit_offset = 0;
  uint64 byte_offset = 0;
  int bit_index = 0;
};

struct synthetic_hint_t
{
  ea_t function_ea = BADADDR;
  qstring member_name;
  qstring hint;
};

qvector<synthetic_hint_t> g_synthetic_hints;

bool resolve_bitfield_access(
      cfunc_t *cfunc,
      const bit_test_match_t &match,
      qstring *replacement,
      bitfield_info_t *field_info=nullptr);
void append_replacement(
      qstring *out,
      const qstring &original,
      const bit_test_match_t &match,
      const qstring &replacement);
void append_colored(qstring *output, const char *text, const char *color);
void append_original_indent(qstring *out, const qstring &original, const std::string &plain);

const synthetic_hint_t *find_synthetic_hint(
      const qstring &member_name,
      ea_t function_ea=BADADDR)
{
  for ( const synthetic_hint_t &candidate : g_synthetic_hints )
  {
    if ( candidate.member_name != member_name )
      continue;
    if ( function_ea == BADADDR || candidate.function_ea == function_ea )
      return &candidate;
  }
  return nullptr;
}

bool get_identifier_at_column(qstring *out, const qstring &tagged_line, int x)
{
  qstring plain_qstr;
  tag_remove(&plain_qstr, tagged_line);
  const std::string plain(plain_qstr.c_str());
  if ( plain.empty() || x < 0 )
    return false;
  if ( x >= int(plain.size()) )
    x = int(plain.size()) - 1;
  if ( !is_identifier_char(plain[x]) )
  {
    if ( x == 0 || !is_identifier_char(plain[x - 1]) )
      return false;
    --x;
  }

  size_t word_start = size_t(x);
  while ( word_start > 0 && is_identifier_char(plain[word_start - 1]) )
    --word_start;
  size_t word_end = size_t(x) + 1;
  while ( word_end < plain.size() && is_identifier_char(plain[word_end]) )
    ++word_end;
  if ( word_start == word_end )
    return false;

  out->clear();
  out->append(plain.c_str() + word_start, word_end - word_start);
  return !out->empty();
}

int count_hint_lines(const qstring &hint)
{
  if ( hint.empty() )
    return 0;
  int lines = 1;
  for ( const char *cursor = hint.c_str(); *cursor != '\0'; ++cursor )
  {
    if ( *cursor == '\n' )
      ++lines;
  }
  return lines;
}

bool parse_member_access_path(
      const std::string &text,
      size_t *cursor,
      qvector<qstring> *member_path)
{
  while ( *cursor < text.size() )
  {
    skip_spaces(text, cursor);
    if ( *cursor >= text.size() )
      return true;

    if ( text[*cursor] == '-' )
    {
      if ( *cursor + 1 >= text.size() || text[*cursor + 1] != '>' )
        return true;
      *cursor += 2;
    }
    else if ( text[*cursor] == '.' )
    {
      ++*cursor;
    }
    else
    {
      return true;
    }

    skip_spaces(text, cursor);
    if ( *cursor >= text.size() || !is_identifier_start(text[*cursor]) )
      return false;
    const size_t member_begin = (*cursor)++;
    while ( *cursor < text.size() && is_identifier_char(text[*cursor]) )
      ++*cursor;
    member_path->push_back(
      text.substr(member_begin, *cursor - member_begin).c_str());
  }
  return true;
}

bool parse_deref_expr(
      const std::string &text,
      size_t deref_start,
      size_t *expr_end,
      size_t *base_start,
      size_t *base_end,
      qstring *base_expr,
      qstring *root_variable,
      qvector<qstring> *member_path,
      uint64 *byte_offset)
{
  size_t cursor = deref_start;
  skip_spaces(text, &cursor);
  if ( cursor >= text.size() || text[cursor] != '*' )
    return false;
  ++cursor;
  skip_spaces(text, &cursor);
  if ( cursor >= text.size() || text[cursor] != '(' )
    return false;
  ++cursor;
  skip_spaces(text, &cursor);
  parse_cast_prefix(text, &cursor);
  skip_spaces(text, &cursor);
  if ( cursor < text.size() && text[cursor] == '&' )
  {
    ++cursor;
    skip_spaces(text, &cursor);
  }

  if ( cursor >= text.size() || !is_identifier_start(text[cursor]) )
    return false;
  const size_t expr_begin = cursor;
  const size_t root_begin = cursor++;
  while ( cursor < text.size() && is_identifier_char(text[cursor]) )
    ++cursor;
  const size_t root_end = cursor;
  qvector<qstring> parsed_path;
  if ( !parse_member_access_path(text, &cursor, &parsed_path) )
    return false;
  size_t expr_finish = cursor;
  while ( expr_finish > expr_begin
       && std::isspace(uchar(text[expr_finish - 1])) != 0 )
  {
    --expr_finish;
  }

  skip_spaces(text, &cursor);
  if ( cursor >= text.size() || text[cursor] != '+' )
    return false;
  ++cursor;

  uint64 parsed_offset = 0;
  if ( !parse_integer_literal(text, &cursor, &parsed_offset) )
    return false;
  skip_spaces(text, &cursor);
  if ( cursor >= text.size() || text[cursor] != ')' )
    return false;
  ++cursor;

  *expr_end = cursor;
  *base_start = expr_begin;
  *base_end = expr_finish;
  *base_expr = text.substr(expr_begin, expr_finish - expr_begin).c_str();
  *root_variable = text.substr(root_begin, root_end - root_begin).c_str();
  *member_path = parsed_path;
  *byte_offset = parsed_offset;
  return true;
}

bool find_bit_test_pattern(
      const std::string &plain,
      size_t search_from,
      bit_test_match_t *match)
{
  size_t marker = plain.find("*(", search_from);
  while ( marker != std::string::npos )
  {
    size_t deref_end = 0;
    size_t base_start = 0;
    size_t base_end = 0;
    qstring base_expr;
    qstring root_variable;
    qvector<qstring> member_path;
    uint64 byte_offset = 0;
    if ( parse_deref_expr(
          plain,
          marker,
          &deref_end,
          &base_start,
          &base_end,
          &base_expr,
          &root_variable,
          &member_path,
          &byte_offset) )
    {
      size_t cursor = deref_end;
      skip_spaces(plain, &cursor);
      if ( cursor < plain.size() && plain[cursor] == '&' )
      {
        ++cursor;
        uint64 mask = 0;
        if ( parse_integer_literal(plain, &cursor, &mask)
          && mask != 0
          && is_pow2(mask) )
        {
          size_t start = marker;
          size_t end = cursor;
          skip_spaces(plain, &end);
          if ( marker > 0 && plain[marker - 1] == '('
            && end < plain.size() && plain[end] == ')' )
          {
            start = marker - 1;
            ++end;
            skip_spaces(plain, &end);
          }
          if ( end + 4 <= plain.size()
            && plain.compare(end, 4, "!= 0") == 0 )
          {
            end += 4;
          }
          else if ( end + 5 <= plain.size()
                 && plain.compare(end, 5, "== 0") == 0 )
          {
            marker = plain.find("*(", marker + 2);
            continue;
          }
          match->start = start;
          match->end = end;
          match->base_start = base_start;
          match->base_end = base_end;
          match->base_expr = base_expr;
          match->root_variable = root_variable;
          match->member_path = member_path;
          match->byte_offset = byte_offset;
          match->mask = mask;
          return true;
        }
      }
    }
    marker = plain.find("*(", marker + 2);
  }
  return false;
}

bool parse_identifier(
      const std::string &text,
      size_t *cursor,
      qstring *identifier)
{
  skip_spaces(text, cursor);
  if ( *cursor >= text.size() || !is_identifier_start(text[*cursor]) )
    return false;
  const size_t begin = (*cursor)++;
  while ( *cursor < text.size() && is_identifier_char(text[*cursor]) )
    ++*cursor;
  *identifier = text.substr(begin, *cursor - begin).c_str();
  return true;
}

bool consume_char(const std::string &text, size_t *cursor, char expected)
{
  skip_spaces(text, cursor);
  if ( *cursor >= text.size() || text[*cursor] != expected )
    return false;
  ++*cursor;
  return true;
}

bool parse_byte_load_line(
      const std::string &plain,
      byte_load_match_t *match)
{
  size_t cursor = 0;
  qstring temp;
  if ( !parse_identifier(plain, &cursor, &temp)
    || !consume_char(plain, &cursor, '=') )
  {
    return false;
  }

  size_t deref_end = 0;
  if ( !parse_deref_expr(
          plain,
          cursor,
          &deref_end,
          &match->base_start,
          &match->base_end,
          &match->base_expr,
          &match->root_variable,
          &match->member_path,
          &match->byte_offset) )
  {
    return false;
  }
  cursor = deref_end;
  if ( !consume_char(plain, &cursor, ';') )
    return false;
  skip_spaces(plain, &cursor);
  if ( cursor != plain.size() )
    return false;

  match->temp = temp;
  return true;
}

const byte_load_match_t *find_byte_load(
      const bitfield_flow_state_t &state,
      const qstring &temp)
{
  for ( size_t i = state.loads.size(); i > 0; --i )
  {
    const byte_load_match_t &load = state.loads[i - 1];
    if ( load.temp == temp )
      return &load;
  }
  return nullptr;
}

const packed_assignment_t *find_packed_assignment(
      const bitfield_flow_state_t &state,
      const qstring &temp)
{
  for ( size_t i = state.packed_assignments.size(); i > 0; --i )
  {
    const packed_assignment_t &assignment = state.packed_assignments[i - 1];
    if ( assignment.target_temp == temp )
      return &assignment;
  }
  return nullptr;
}

bool get_shifted_temp_bitfield_replacement(
      cfunc_t *cfunc,
      const bitfield_flow_state_t &state,
      const qstring &temp,
      uint64 shift,
      qstring *replacement,
      bitfield_info_t *field_info=nullptr)
{
  if ( shift >= 64 )
    return false;
  const byte_load_match_t *load = find_byte_load(state, temp);
  if ( load == nullptr )
    return false;

  bit_test_match_t bit_match;
  bit_match.base_start = load->base_start;
  bit_match.base_end = load->base_end;
  bit_match.base_expr = load->base_expr;
  bit_match.root_variable = load->root_variable;
  bit_match.member_path = load->member_path;
  bit_match.byte_offset = load->byte_offset;
  bit_match.mask = uint64(1) << shift;
  return resolve_bitfield_access(cfunc, bit_match, replacement, field_info);
}

void clear_synthetic_hints(ea_t function_ea)
{
  for ( size_t i = g_synthetic_hints.size(); i > 0; --i )
  {
    if ( g_synthetic_hints[i - 1].function_ea == function_ea )
      g_synthetic_hints.erase(g_synthetic_hints.begin() + i - 1);
  }
}

void register_synthetic_hint(ea_t function_ea, const bitfield_info_t &info)
{
  if ( function_ea == BADADDR || info.member_name.empty() )
    return;

  qstring type_text = info.type_text;
  if ( type_text.empty() )
    type_text = "bool";

  synthetic_hint_t hint;
  hint.function_ea = function_ea;
  hint.member_name = info.member_name;
  hint.hint.sprnt(
    "(off=0x%" FMT_64 "X bit=%d) %s",
    info.byte_offset,
    info.bit_index,
    type_text.c_str());

  for ( synthetic_hint_t &existing : g_synthetic_hints )
  {
    if ( existing.function_ea == hint.function_ea
      && existing.member_name == hint.member_name )
    {
      existing.hint = hint.hint;
      return;
    }
  }
  g_synthetic_hints.push_back(hint);
}

bool rewrite_shifted_temp_tests(
      cfunc_t *cfunc,
      const bitfield_flow_state_t &state,
      simpleline_t *line,
      qvector<int> *lines_to_delete)
{
  qstring plain_qstr;
  tag_remove(&plain_qstr, line->line);
  const std::string plain(plain_qstr.c_str());
  size_t marker = 0;
  bool changed = false;
  qstring rewritten;
  size_t search_from = 0;

  while ( marker < plain.size() )
  {
    size_t cursor = marker;
    qstring temp;
    if ( !parse_identifier(plain, &cursor, &temp) )
    {
      ++marker;
      continue;
    }
    skip_spaces(plain, &cursor);
    if ( cursor + 2 > plain.size() || plain.compare(cursor, 2, ">>") != 0 )
    {
      marker = cursor;
      continue;
    }
    cursor += 2;
    uint64 shift = 0;
    if ( !parse_integer_literal(plain, &cursor, &shift) )
    {
      marker = cursor;
      continue;
    }

    qstring replacement;
    bitfield_info_t field_info;
    if ( !get_shifted_temp_bitfield_replacement(cfunc, state, temp, shift, &replacement, &field_info) )
    {
      marker = cursor;
      continue;
    }

    const qstring original = line->line;
    const char *raw_begin = original.c_str();
    const char *raw_search = tag_advance(raw_begin, int(search_from));
    const char *raw_match = tag_advance(raw_begin, int(marker));
    rewritten.append(raw_search, raw_match - raw_search);

    bit_test_match_t color_match;
    const char *arrow = strstr(replacement.c_str(), "->");
    const char *dot = strchr(replacement.c_str(), '.');
    const char *split = arrow != nullptr ? arrow : dot;
    if ( split == nullptr )
    {
      color_match.root_variable = replacement;
    }
    else
    {
      color_match.root_variable.append(replacement.c_str(), split - replacement.c_str());
    }
    append_replacement(&rewritten, original, color_match, replacement);
    search_from = cursor;
    marker = cursor;
    changed = true;
    debug_log(
      "shift rewrite hit: %s >> %" FMT_64 "u -> %s",
      temp.c_str(),
      shift,
      replacement.c_str());
    register_synthetic_hint(cfunc->entry_ea, field_info);
    const byte_load_match_t *load = find_byte_load(state, temp);
    if ( load != nullptr && load->line_number >= 0 )
      lines_to_delete->push_back(load->line_number);
  }

  if ( changed )
  {
    const qstring original = line->line;
    const char *raw_tail = tag_advance(original.c_str(), int(search_from));
    rewritten.append(raw_tail);
    line->line.swap(rewritten);
  }
  return changed;
}

bool parse_packed_bit_assignment_line(
      const std::string &plain,
      packed_assignment_t *match)
{
  size_t cursor = 0;
  if ( !parse_identifier(plain, &cursor, &match->target_temp)
    || !consume_char(plain, &cursor, '=') )
  {
    return false;
  }

  skip_spaces(plain, &cursor);
  if ( cursor >= plain.size() || plain[cursor] != '(' )
    return false;
  ++cursor;
  size_t expr_begin = cursor;
  int depth = 0;
  while ( cursor + 2 <= plain.size() )
  {
    if ( plain[cursor] == '(' )
      ++depth;
    else if ( plain[cursor] == ')' )
    {
      if ( depth == 0 )
        return false;
      --depth;
    }
    else if ( depth == 0 && plain.compare(cursor, 2, "<<") == 0 )
    {
      break;
    }
    ++cursor;
  }
  if ( cursor + 2 > plain.size() || plain.compare(cursor, 2, "<<") != 0 )
    return false;
  size_t expr_end = cursor;
  cursor += 2;
  uint64 shift = 0;
  if ( !parse_integer_literal(plain, &cursor, &shift) || shift >= 8 )
    return false;
  match->shift = shift;
  if ( !consume_char(plain, &cursor, ')') )
    return false;
  skip_spaces(plain, &cursor);
  if ( cursor >= plain.size() || plain[cursor] != '|' )
    return false;
  ++cursor;

  qstring old_temp;
  if ( !parse_identifier(plain, &cursor, &old_temp) )
    return false;
  skip_spaces(plain, &cursor);
  if ( cursor >= plain.size() || plain[cursor] != '&' )
    return false;
  ++cursor;
  uint64 clear_mask = 0;
  if ( !parse_integer_literal(plain, &cursor, &clear_mask) )
    return false;
  if ( clear_mask != (0xFFu & ~(uint64(1) << shift)) )
    return false;
  if ( !consume_char(plain, &cursor, ';') )
    return false;
  skip_spaces(plain, &cursor);
  if ( cursor != plain.size() )
    return false;

  while ( expr_end > expr_begin && std::isspace(uchar(plain[expr_end - 1])) != 0 )
    --expr_end;
  match->source_expr = plain.substr(expr_begin, expr_end - expr_begin).c_str();
  return true;
}

bool parse_byte_store_line(
      const std::string &plain,
      byte_store_match_t *match)
{
  size_t cursor = 0;
  if ( !parse_deref_expr(
          plain,
          cursor,
          &cursor,
          &match->base_start,
          &match->base_end,
          &match->base_expr,
          &match->root_variable,
          &match->member_path,
          &match->byte_offset)
    || !consume_char(plain, &cursor, '=')
    || !parse_identifier(plain, &cursor, &match->source_temp)
    || !consume_char(plain, &cursor, ';') )
  {
    return false;
  }
  skip_spaces(plain, &cursor);
  if ( cursor != plain.size() )
    return false;
  match->start = 0;
  match->end = plain.size();
  return true;
}

bool rewrite_byte_store(
      cfunc_t *cfunc,
      const bitfield_flow_state_t &state,
      simpleline_t *line,
      qvector<int> *lines_to_delete)
{
  qstring plain_qstr;
  tag_remove(&plain_qstr, line->line);
  const std::string plain(plain_qstr.c_str());
  byte_store_match_t store;
  if ( !parse_byte_store_line(plain, &store) )
    return false;

  const packed_assignment_t *packed = find_packed_assignment(state, store.source_temp);
  if ( packed == nullptr )
    return false;

  const byte_load_match_t *load = nullptr;
  for ( size_t i = state.loads.size(); i > 0; --i )
  {
    const byte_load_match_t &candidate = state.loads[i - 1];
    if ( candidate.root_variable == store.root_variable
      && candidate.base_expr == store.base_expr
      && candidate.byte_offset == store.byte_offset )
    {
      load = &candidate;
      break;
    }
  }
  if ( load == nullptr )
    return false;

  qstring replacement;
  bitfield_info_t field_info;
  bit_test_match_t bit_match;
  bit_match.base_start = store.base_start;
  bit_match.base_end = store.base_end;
  bit_match.base_expr = store.base_expr;
  bit_match.root_variable = store.root_variable;
  bit_match.member_path = store.member_path;
  bit_match.byte_offset = store.byte_offset;
  bit_match.mask = uint64(1) << packed->shift;
  resolve_bitfield_access(cfunc, bit_match, &replacement, &field_info);
  if ( replacement.empty() )
    return false;

  qstring rewritten;
  append_original_indent(&rewritten, line->line, plain);
  bit_test_match_t color_match;
  color_match.root_variable = store.root_variable;
  append_replacement(&rewritten, line->line, color_match, replacement);
  append_colored(&rewritten, " = ", SCOLOR_SYMBOL);
  append_colored(&rewritten, packed->source_expr.c_str(), SCOLOR_LIBNAME);
  append_colored(&rewritten, ";", SCOLOR_SYMBOL);
  line->line.swap(rewritten);
  debug_log(
    "store rewrite hit: %s = %s",
    replacement.c_str(),
    packed->source_expr.c_str());
  register_synthetic_hint(cfunc->entry_ea, field_info);
  if ( packed->line_number >= 0 )
    lines_to_delete->push_back(packed->line_number);
  return true;
}

void rewrite_packed_assignment_line(
      simpleline_t *line,
      const packed_assignment_t &packed)
{
  qstring plain_qstr;
  tag_remove(&plain_qstr, line->line);
  const std::string plain(plain_qstr.c_str());
  qstring rewritten;
  append_original_indent(&rewritten, line->line, plain);
  append_colored(&rewritten, packed.target_temp.c_str(), SCOLOR_LIBNAME);
  append_colored(&rewritten, " = ", SCOLOR_SYMBOL);
  append_colored(&rewritten, packed.source_expr.c_str(), SCOLOR_LIBNAME);
  append_colored(&rewritten, ";", SCOLOR_SYMBOL);
  line->line.swap(rewritten);
}

const lvar_t *find_lvar(cfunc_t *cfunc, const qstring &name)
{
  const lvars_t *lvars = cfunc->get_lvars();
  for ( const lvar_t &lvar : *lvars )
    if ( lvar.name == name )
      return &lvar;
  return nullptr;
}

bool get_lvar_udt(cfunc_t *cfunc, const qstring &name, tinfo_t *udt_type)
{
  const lvar_t *lvar = find_lvar(cfunc, name);
  if ( lvar == nullptr )
  {
    debug_log("type miss: local variable '%s' not found", name.c_str());
    return false;
  }

  tinfo_t type = lvar->type();
  qstring type_text;
  type.print(&type_text);
  debug_log("type probe: %s : %s", name.c_str(), type_text.c_str());
  if ( type.is_ptr_or_array() )
    type = type.get_ptrarr_object();
  if ( !type.is_udt() )
  {
    debug_log("type miss: '%s' pointee is not a UDT", name.c_str());
    return false;
  }
  *udt_type = type;
  return true;
}

bool resolve_member_path_type(
      tinfo_t *type,
      const qvector<qstring> &member_path,
      qstring *display_base)
{
  for ( size_t path_index = 0; path_index < member_path.size(); ++path_index )
  {
    const qstring &member_name = member_path[path_index];
    if ( type->is_ptr_or_array() )
      *type = type->get_ptrarr_object();
    if ( !type->is_udt() )
    {
      debug_log(
        "type miss: '%s' parent is not a UDT",
        member_name.c_str());
      return false;
    }

    udm_t member;
    if ( type->get_udm(&member, member_name.c_str()) < 0 )
    {
      qstring type_text;
      type->print(&type_text);
      const char *type_name = type_text.c_str();
      const char *last_space = strrchr(type_name, ' ');
      if ( last_space != nullptr )
        type_name = last_space + 1;
      const size_t type_name_len = qstrlen(type_name);
      const size_t member_name_len = member_name.length();
      const bool is_final_path_component = path_index + 1 == member_path.size();
      if ( is_final_path_component
        || (member_name_len <= type_name_len
        && strcmp(type_name + type_name_len - member_name_len, member_name.c_str()) == 0 )
      )
      {
        tinfo_t named_type;
        if ( is_final_path_component
          && named_type.get_named_type(nullptr, member_name.c_str(), BTF_STRUCT, true, true)
          && named_type.is_udt() )
        {
          *type = named_type;
          qstring named_type_text;
          type->print(&named_type_text);
          debug_log(
            "type qualifier resolved: member '%s' -> named type %s",
            member_name.c_str(),
            named_type_text.c_str());
        }
        const size_t suffix_len = member_name.length() + 1;
        if ( display_base != nullptr
          && display_base->length() >= suffix_len
          && (*display_base)[display_base->length() - suffix_len] == '.' )
        {
          display_base->remove(display_base->length() - suffix_len, suffix_len);
        }
        debug_log(
          "type qualifier skip: member '%s' treated as suffix of %s",
          member_name.c_str(),
          type_text.c_str());
        continue;
      }
      debug_log(
        "type miss: member '%s' not found in %s",
        member_name.c_str(),
        type_text.c_str());
      return false;
    }

    if ( member.is_baseclass() && display_base != nullptr )
    {
      const size_t suffix_len = member_name.length() + 1;
      if ( display_base->length() >= suffix_len
        && (*display_base)[display_base->length() - suffix_len] == '.' )
      {
        display_base->remove(display_base->length() - suffix_len, suffix_len);
      }
    }

    *type = member.type;
  }
  if ( type->is_ptr_or_array() )
    *type = type->get_ptrarr_object();
  return type->is_udt();
}

bool find_one_bit_field(
      const tinfo_t &udt_type,
      uint64 bit_offset,
      bitfield_info_t *field_info)
{
  udt_type_data_t udt;
  if ( !udt_type.get_udt_details(&udt) )
  {
    debug_log("udt miss: get_udt_details failed");
    return false;
  }

  for ( const udm_t &member : udt )
  {
    if ( !member.is_bitfield() || member.size != 1 )
      continue;
    if ( member.offset == bit_offset )
    {
      field_info->member_name = member.name;
      field_info->type_text.clear();
      member.type.print(&field_info->type_text);
      field_info->bit_offset = bit_offset;
      field_info->byte_offset = bit_offset / 8;
      field_info->bit_index = int(bit_offset % 8);
      debug_log(
        "field hit: bit_offset=0x%" FMT_64 "X member=%s type=%s",
        bit_offset,
        field_info->member_name.c_str(),
        field_info->type_text.c_str());
      return !field_info->member_name.empty();
    }
  }
  debug_log("field miss: no one-bit bitfield at bit_offset=0x%" FMT_64 "X", bit_offset);
  return false;
}

bool resolve_bitfield_access(
      cfunc_t *cfunc,
      const bit_test_match_t &match,
      qstring *replacement,
      bitfield_info_t *field_info)
{
  const int bit_index = single_bit_index(match.mask);
  if ( bit_index < 0 || bit_index >= 64 )
    return false;

  tinfo_t udt_type;
  if ( !get_lvar_udt(cfunc, match.root_variable, &udt_type) )
    return false;
  qstring display_base = match.base_expr;
  if ( !resolve_member_path_type(&udt_type, match.member_path, &display_base) )
    return false;

  bitfield_info_t resolved_info;
  const uint64 bit_offset = match.byte_offset * 8 + uint64(bit_index);
  if ( !find_one_bit_field(udt_type, bit_offset, &resolved_info) )
    return false;

  *replacement = display_base;
  replacement->append(match.member_path.empty() ? "->" : ".");
  replacement->append(resolved_info.member_name);
  if ( field_info != nullptr )
    *field_info = resolved_info;
  debug_log(
    "rewrite hit: %s byte=0x%" FMT_64 "X mask=0x%" FMT_64 "X -> %s",
    match.base_expr.c_str(),
    match.byte_offset,
    match.mask,
    replacement->c_str());
  return true;
}

void append_colored(qstring *output, const char *text, const char *color)
{
  output->append(SCOLOR_ON);
  output->append(color);
  output->append(text);
  output->append(SCOLOR_OFF);
  output->append(color);
}

void append_address_tags(
      qstring *out,
      const qstring &original,
      size_t plain_start,
      size_t plain_end)
{
  const char *raw_begin = original.c_str();
  const char *raw = tag_advance(raw_begin, int(plain_start));
  const char *raw_end = tag_advance(raw_begin, int(plain_end));
  constexpr size_t color_addr_tag_size = 2 + COLOR_ADDR_SIZE;

  while ( raw + color_addr_tag_size <= raw_end )
  {
    if ( raw[0] == COLOR_ON && raw[1] == COLOR_ADDR )
    {
      out->append(raw, color_addr_tag_size);
      raw += color_addr_tag_size;
      continue;
    }
    ++raw;
  }
}

void append_original_indent(qstring *out, const qstring &original, const std::string &plain)
{
  size_t indent_end = 0;
  while ( indent_end < plain.size() && std::isspace(uchar(plain[indent_end])) != 0 )
    ++indent_end;
  const char *raw_begin = original.c_str();
  const char *raw_indent_end = tag_advance(raw_begin, int(indent_end));
  out->append(raw_begin, raw_indent_end - raw_begin);
}

void append_replacement(
      qstring *out,
      const qstring &original,
      const bit_test_match_t &match,
      const qstring &replacement)
{
  const char *text = replacement.c_str();
  const size_t root_len = match.root_variable.length();
  if ( root_len == 0 || strncmp(text, match.root_variable.c_str(), root_len) != 0 )
  {
    out->append(replacement);
    return;
  }

  append_address_tags(out, original, match.base_start, match.base_start + root_len);
  append_colored(out, match.root_variable.c_str(), SCOLOR_LIBNAME);
  append_colored(out, text + root_len, SCOLOR_SYMBOL);
}

bool rewrite_bitfield_line(cfunc_t *cfunc, simpleline_t *line)
{
  qstring plain_qstr;
  tag_remove(&plain_qstr, line->line);
  const std::string plain(plain_qstr.c_str());
  const qstring original = line->line;

  size_t search_from = 0;
  bool changed = false;
  qstring rewritten;
  while ( search_from < plain.size() )
  {
    bit_test_match_t match;
    if ( !find_bit_test_pattern(plain, search_from, &match) )
      break;
    debug_log(
      "pattern hit: function=%a line='%s' var=%s byte=0x%" FMT_64 "X mask=0x%" FMT_64 "X",
      cfunc->entry_ea,
      plain.c_str(),
      match.base_expr.c_str(),
      match.byte_offset,
      match.mask);

    qstring replacement;
    bitfield_info_t field_info;
    if ( !resolve_bitfield_access(cfunc, match, &replacement, &field_info) )
    {
      search_from = match.end > search_from ? match.end : search_from + 1;
      continue;
    }

    const char *raw_begin = original.c_str();
    const char *raw_search = tag_advance(raw_begin, int(search_from));
    const char *raw_match = tag_advance(raw_begin, int(match.start));
    rewritten.append(raw_search, raw_match - raw_search);
    append_replacement(&rewritten, original, match, replacement);
    search_from = match.end;
    changed = true;
    register_synthetic_hint(cfunc->entry_ea, field_info);
  }

  if ( changed )
  {
    const char *raw_tail = tag_advance(original.c_str(), int(search_from));
    rewritten.append(raw_tail);
    line->line.swap(rewritten);
  }
  return changed;
}

struct bitfield_pseudocode_plugmod_t : plugmod_t
{
  struct ui_listener_t : event_listener_t
  {
    bitfield_pseudocode_plugmod_t *plugin = nullptr;

    explicit ui_listener_t(bitfield_pseudocode_plugmod_t *owner) : plugin(owner) {}

    ssize_t idaapi on_event(ssize_t code, va_list va) override
    {
      if ( plugin == nullptr )
        return 0;
      if ( code == ui_get_custom_viewer_hint )
      {
        qstring *hint = va_arg(va, qstring *);
        TWidget *viewer = va_arg(va, TWidget *);
        place_t *place = va_arg(va, place_t *);
        int *important_lines = va_arg(va, int *);
        return plugin->custom_viewer_hint(hint, viewer, place, important_lines);
      }
      if ( code == ui_widget_invisible )
      {
        TWidget *viewer = va_arg(va, TWidget *);
        plugin->remove_pseudocode_widget(viewer);
      }
      return 0;
    }
  };

  bitfield_pseudocode_plugmod_t() : ui_listener(this)
  {
    debug_log("plugin init: object-color=SCOLOR_LIBNAME");
    install_hexrays_callback(decompiler_callback, this);
    hook_event_listener(HT_UI, &ui_listener);
  }

  ~bitfield_pseudocode_plugmod_t() override
  {
    debug_log("plugin unload");
    unhook_event_listener(HT_UI, &ui_listener);
    remove_hexrays_callback(decompiler_callback, this);
  }

  bool idaapi run(size_t) override
  {
    return false;
  }

  ssize_t create_hint(vdui_t *vu, qstring *hint, int *important_lines)
  {
    if ( vu == nullptr
      || hint == nullptr
      || important_lines == nullptr
      || !vu->valid()
      || vu->cfunc == nullptr
      || !vu->get_current_item(USE_MOUSE) )
    {
      return 0;
    }

    const int line_number = vu->cpos.lnnum;
    if ( line_number < 0 || line_number >= vu->cfunc->sv.size() )
      return 0;

    qstring member_name;
    if ( !get_identifier_at_column(&member_name, vu->cfunc->sv[line_number].line, vu->cpos.x) )
      return 0;

    if ( const synthetic_hint_t *candidate = find_synthetic_hint(member_name, vu->cfunc->entry_ea) )
    {
      *hint = candidate->hint;
      *important_lines = count_hint_lines(candidate->hint);
      debug_log(
        "hexrays hint hit: function=%a member=%s hint=%s",
        vu->cfunc->entry_ea,
        member_name.c_str(),
        hint->c_str());
      return 1;
    }
    return 0;
  }

  bool is_pseudocode_viewer(TWidget *viewer) const
  {
    return viewer != nullptr && pseudocode_widgets.has(viewer);
  }

  void add_pseudocode_viewer(vdui_t *vu)
  {
    if ( vu != nullptr && vu->ct != nullptr && !pseudocode_widgets.has(vu->ct) )
    {
      pseudocode_widgets.push_back(vu->ct);
      debug_log("track pseudocode viewer: %p", vu->ct);
    }
  }

  void remove_pseudocode_viewer(vdui_t *vu)
  {
    if ( vu == nullptr || vu->ct == nullptr )
      return;
    remove_pseudocode_widget(vu->ct);
  }

  void remove_pseudocode_widget(TWidget *viewer)
  {
    if ( viewer == nullptr )
      return;
    for ( size_t i = pseudocode_widgets.size(); i > 0; --i )
    {
      if ( pseudocode_widgets[i - 1] == viewer )
      {
        pseudocode_widgets.erase(pseudocode_widgets.begin() + i - 1);
        debug_log("untrack pseudocode viewer: %p", viewer);
        return;
      }
    }
  }

  ssize_t custom_viewer_hint(
        qstring *hint,
        TWidget *viewer,
        place_t *place,
        int *important_lines)
  {
    if ( hint == nullptr
      || viewer == nullptr
      || place == nullptr
      || important_lines == nullptr
      || !is_pseudocode_viewer(viewer) )
    {
      return 0;
    }

    listing_location_t loc;
    if ( !get_custom_viewer_location(&loc, viewer, CVLF_USE_MOUSE)
      || loc.text == nullptr
      || loc.loc == nullptr )
    {
      return 0;
    }

    const int x = loc.loc->renderer_info().pos.cx;
    qstring member_name;
    if ( !get_identifier_at_column(&member_name, *loc.text, x) )
      return 0;

    const synthetic_hint_t *candidate = find_synthetic_hint(member_name);
    if ( candidate == nullptr )
      return 0;

    *hint = candidate->hint;
    *important_lines = count_hint_lines(candidate->hint);
    debug_log(
      "viewer hint hit: viewer=%p x=%d member=%s hint=%s",
      viewer,
      x,
      member_name.c_str(),
      candidate->hint.c_str());
    return 1;
  }

  void rewrite(cfunc_t *cfunc)
  {
    debug_log("hxe_func_printed: function=%a lines=%d", cfunc->entry_ea, cfunc->sv.size());
    clear_synthetic_hints(cfunc->entry_ea);
    size_t rewritten_count = 0;
    bitfield_flow_state_t flow_state;
    for ( int line_number = 0; line_number < cfunc->sv.size(); ++line_number )
    {
      simpleline_t *line = &cfunc->sv[line_number];
      qstring plain_qstr;
      tag_remove(&plain_qstr, line->line);
      const std::string plain(plain_qstr.c_str());

      byte_load_match_t load;
      if ( parse_byte_load_line(plain, &load) )
      {
        load.line_number = line_number;
        debug_log(
          "byte load hit: %s = %s + 0x%" FMT_64 "X",
          load.temp.c_str(),
          load.base_expr.c_str(),
          load.byte_offset);
        flow_state.loads.push_back(load);
      }

      packed_assignment_t packed;
      if ( parse_packed_bit_assignment_line(plain, &packed) )
      {
        packed.line_number = line_number;
        debug_log(
          "packed assignment hit: %s bit=0x%" FMT_64 "X source=%s",
          packed.target_temp.c_str(),
          packed.shift,
          packed.source_expr.c_str());
        flow_state.packed_assignments.push_back(packed);
        continue;
      }

      bool changed = false;
      changed |= rewrite_shifted_temp_tests(cfunc, flow_state, line, &flow_state.lines_to_delete);
      changed |= rewrite_byte_store(cfunc, flow_state, line, &flow_state.lines_to_delete);
      changed |= rewrite_bitfield_line(cfunc, line);
      if ( changed )
        ++rewritten_count;
    }
    std::sort(flow_state.lines_to_delete.begin(), flow_state.lines_to_delete.end());
    int last_erased = -1;
    for ( size_t i = flow_state.lines_to_delete.size(); i > 0; --i )
    {
      const int line_number = flow_state.lines_to_delete[i - 1];
      if ( line_number == last_erased || line_number < 0 || line_number >= cfunc->sv.size() )
        continue;
      cfunc->sv.erase(cfunc->sv.begin() + line_number);
      last_erased = line_number;
      ++rewritten_count;
    }
    if ( rewritten_count != 0 )
      msg("%s: rewrote %" FMT_Z " bitfield pseudocode line(s) in %a\n",
          PLUGIN_NAME,
          rewritten_count,
          cfunc->entry_ea);
  }

  static ssize_t idaapi decompiler_callback(
        void *user_data,
        hexrays_event_t event,
        va_list va)
  {
    auto *plugin = static_cast<bitfield_pseudocode_plugmod_t *>(user_data);
    if ( event == hxe_func_printed )
    {
      plugin->rewrite(va_arg(va, cfunc_t *));
      return 0;
    }
    if ( event == hxe_create_hint )
    {
      vdui_t *vu = va_arg(va, vdui_t *);
      qstring *hint = va_arg(va, qstring *);
      int *important_lines = va_arg(va, int *);
      return plugin->create_hint(vu, hint, important_lines);
    }
    if ( event == hxe_open_pseudocode || event == hxe_switch_pseudocode )
    {
      plugin->add_pseudocode_viewer(va_arg(va, vdui_t *));
      return 0;
    }
    if ( event == hxe_close_pseudocode )
    {
      plugin->remove_pseudocode_viewer(va_arg(va, vdui_t *));
      return 0;
    }
    return 0;
  }

  ui_listener_t ui_listener;
  qvector<TWidget *> pseudocode_widgets;
};

plugmod_t *idaapi init()
{
  if ( !init_hexrays_plugin() )
    return nullptr;
  return new bitfield_pseudocode_plugmod_t;
}

} // namespace

plugin_t PLUGIN =
{
  IDP_INTERFACE_VERSION,
  PLUGIN_HIDE | PLUGIN_MULTI,
  init,
  nullptr,
  nullptr,
  "Displays raw typed-pointer bit tests as named bitfield member accesses.",
  "",
  PLUGIN_NAME,
  ""
};
