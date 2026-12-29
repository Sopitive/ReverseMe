// Limited expression decompiler for static integer methods and CPython functions.
// No class loading, interpreter, or execution of the inspected file.
#include "winapp/MdMeta.h"
#include "winapp/PeLite.h"
#include "winapp/Run.h"
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace wa {
namespace {
using std::string;
using std::vector;
using Bytes = std::string_view;
void require(bool ok, const char *message = "truncated or malformed bytecode") {
    if (!ok)
        throw std::runtime_error(message);
}
struct Reader {
    Bytes data;
    size_t pos = 0;
    Bytes take(size_t n) {
        require(pos <= data.size() && n <= data.size() - pos);
        auto result = data.substr(pos, n);
        pos += n;
        return result;
    }
    unsigned byte() { return uint8_t(take(1)[0]); }
    unsigned be16() {
        unsigned hi = byte();
        return hi * 256 + byte();
    }
    uint32_t be32() {
        uint32_t hi = be16();
        return (hi << 16) | be16();
    }
    uint32_t le32() {
        uint32_t v = 0;
        for (int i = 0; i < 4; i++)
            v |= byte() << (8 * i);
        return v;
    }
};
enum Format { JVM, CIL, Python };
struct Method {
    Format format;
    Bytes code;
    unsigned argc;
    vector<string> constants{};
};
Method javaMethod(Bytes data, Bytes target) {
    Reader r{data};
    require(r.be32() == 0xcafebabe);
    r.take(4);
    vector<Bytes> pool(r.be16());
    vector<string> ints(pool.size());
    for (size_t i = 1; i < pool.size(); i++) {
        switch (r.byte()) {
        case 1:
            pool[i] = r.take(r.be16());
            break;
        case 3:
            ints[i] = std::to_string(int32_t(r.be32()));
            break;
        case 4:
        case 9:
        case 10:
        case 11:
        case 12:
        case 17:
        case 18:
            r.take(4);
            break;
        case 5:
        case 6:
            r.take(8);
            require(++i < pool.size());
            break;
        case 7:
        case 8:
        case 16:
        case 19:
        case 20:
            r.take(2);
            break;
        case 15:
            r.take(3);
            break;
        default:
            require(false, "unknown class constant");
        }
    }
    r.take(6);
    r.take(2 * r.be16());
    Method result{JVM, {}, 0};
    bool found = false;
    for (int group = 0; group < 2; group++) {
        for (unsigned n = r.be16(); n; n--) {
            unsigned flags = r.be16();
            auto name = pool.at(r.be16());
            auto desc = pool.at(r.be16());
            bool selected = group == 1 && name == target;
            if (selected) {
                require(!found, "ambiguous JVM method name");
                found = true;
                require((flags & 8) && desc.size() >= 3 && desc.front() == '(' &&
                            desc.substr(desc.size() - 2) == ")I" &&
                            desc.substr(1, desc.size() - 3).find_first_not_of('I') == Bytes::npos,
                        "expected static int method with int parameters");
                result.argc = unsigned(desc.size() - 3);
            }
            for (unsigned a = r.be16(); a; a--) {
                auto attr = pool.at(r.be16());
                Reader body{r.take(r.be32())};
                if (!selected || attr != "Code")
                    continue;
                body.take(4);
                result.code = body.take(body.be32());
                require(!body.be16(), "JVM exception handlers unsupported");
            }
        }
    }
    require(found && !result.code.empty(), "JVM method body not found");
    result.constants = std::move(ints);
    return result;
}

Method cilMethod(const Metadata &md, const PeInfo &pe, Bytes target) {
    unsigned row = 0;
    for (unsigned i = 1; i <= md.rows(T_MethodDef); i++) {
        if (md.str(md.cell(T_MethodDef, i, 3)) != target)
            continue;
        require(!row, "ambiguous CIL method name");
        row = i;
    }
    require(row, "CIL method not found");
    require((md.cell(T_MethodDef,row,1) & 7) == 0, "expected a managed IL method");
    auto sig = md.methodSig(md.blob(md.cell(T_MethodDef, row, 4)));
    require(sig.ok && !sig.hasThis && !sig.genericCount && sig.ret == "Int32" &&
                std::all_of(sig.params.begin(), sig.params.end(), [](auto &t) { return t == "Int32"; }),
            "expected static Int32 method with Int32 parameters");
    auto off = RvaToOff(pe, md.cell(T_MethodDef, row, 0));
    const auto &data = md.data();
    require(off && off < data.size(), "missing method body");
    Reader r{Bytes(reinterpret_cast<const char *>(data.data() + off), data.size() - off)};
    unsigned flags = r.byte(), len = 0;
    if ((flags & 3) == 2)
        len = flags >> 2;
    else {
        require((flags & 11) == 3, "unsupported IL header or extra sections");
        unsigned size = (r.byte() >> 4) * 4;
        require(size >= 12);
        r.take(2);
        len = r.le32();
        r.take(size - 8);
    }
    return {CIL, r.take(len), unsigned(sig.params.size())};
}

// Read only the subset of marshal used for simple 3.14 modules. References
// are indices into a bounded table, never recursively materialized.
struct PyReader {
    Reader r;
    struct Item {
        char type = 0;
        Bytes text{};
        int32_t number = 0;
    };
    vector<Item> refs;
    Bytes target;
    Method result{Python, {}, 0};
    unsigned remaining = 100000;
    Item read(unsigned depth = 0, vector<string> *constants = nullptr) {
        require(depth <= 48 && remaining, "Python object limit reached");
        --remaining;
        unsigned tag = r.byte();
        Item v{char(tag & 127)};
        size_t id = refs.size();
        if (tag & 128)
            refs.push_back({});
        switch (v.type) {
        case 'r':
            v = refs.at(r.le32());
            require(v.type != 0);
            break;
        case 'N':
        case 'F':
        case 'T':
        case '.':
            break;
        case 'i':
            v.number = int32_t(r.le32());
            break;
        case 'g':
            r.take(8);
            break;
        case 's':
        case 'u':
        case 'a':
        case 'A':
        case 't':
            v.text = r.take(r.le32());
            break;
        case 'z':
        case 'Z':
            v.text = r.take(r.byte());
            break;
        case ')':
        case '(': {
            unsigned count = v.type == ')' ? r.byte() : r.le32();
            for (unsigned i = 0; i < count; i++) {
                auto x = read(depth + 1);
                if (constants)
                    constants->push_back(x.type == 'i' ? std::to_string(x.number) : "");
            }
            break;
        }
        case 'c': {
            unsigned args = r.le32();
            r.le32();
            unsigned kw = r.le32();
            r.le32();
            unsigned flags = r.le32();
            auto body = read(depth + 1);
            require(body.type == 's');
            vector<string> values;
            auto tuple = read(depth + 1, &values);
            require(tuple.type == ')' || tuple.type == '(');
            for (int i = 0; i < 4; i++)
                read(depth + 1); // names, locals, kinds, filename
            auto name = read(depth + 1);
            read(depth + 1);
            r.le32();
            read(depth + 1);
            auto handlers = read(depth + 1);
            if (name.text == target) {
                require(result.code.empty(), "ambiguous Python function name");
                require(!kw && !(flags & 0x2ac) && handlers.type == 's' && handlers.text.empty(),
                        "unsupported Python signature or handlers");
                result = {Python, body.text, args, std::move(values)};
            }
            break;
        }
        default:
            require(false, "unsupported Python marshal item");
        }
        if (tag & 128)
            refs[id] = v;
        return v;
    }
    Method parse() {
        require(r.le32() == 0x0a0d0e2b, "only CPython 3.14 cache files are supported");
        require(r.le32() <= 3);
        r.take(8);
        require(read().type == 'c' && r.pos == r.data.size());
        require(!result.code.empty(), "Python function not found");
        return std::move(result);
    }
};

// Each supported instruction either transforms a scalar stack or splits it
// into two terminating paths. Restrict jumps to forward instruction boundaries.
struct Expressions {
    const Method &m;
    int budget = 1024;
    vector<unsigned char> marks;
    explicit Expressions(const Method &method) : m(method), marks(m.code.size()) {
        require(m.argc <= 32 && m.code.size() <= 16384, "method too large");
    }
    string eval(size_t pc = 0, vector<string> stack = {}, int depth = 0) {
        require(depth < 12, "too many conditional branches");
        Reader r{m.code, pc};
        auto pop = [&]() {
            require(!stack.empty(), "empty operand stack");
            auto x = stack.back();
            stack.pop_back();
            return x;
        };
        auto arg = [&](unsigned n) {
            require(n < m.argc, "unsupported local variable");
            stack.push_back("a" + std::to_string(n));
        };
        auto num = [&](int n) { stack.push_back(std::to_string(n)); };
        auto constant = [&](unsigned i) {
            require(i < m.constants.size() && !m.constants[i].empty(), "expected integer constant");
            stack.push_back(m.constants[i]);
        };
        auto binary = [&](string op) {
            auto b = pop();
            auto a = pop();
            stack.push_back("(" + a + " " + op + " " + b + ")");
        };
        while (r.pos < m.code.size()) {
            require(--budget > 0 && stack.size() <= 64, "expression limit reached");
            size_t start = r.pos;
            unsigned op = r.byte();
            bool ret = false;
            int64_t dest = -1;
            string test;
            bool jump = false, reverse = false;
            if (m.format == JVM) {
                if (op == 0) {
                } else if (op >= 2 && op <= 8)
                    num(int(op) - 3);
                else if (op == 16)
                    num(int8_t(r.byte()));
                else if (op == 17)
                    num(int16_t(r.be16()));
                else if (op == 18 || op == 19)
                    constant(op == 18 ? r.byte() : r.be16());
                else if (op == 21)
                    arg(r.byte());
                else if (op >= 26 && op <= 29)
                    arg(op - 26);
                else if (op == 96 || op == 100 || op == 104)
                    binary(op == 96 ? "+" : op == 100 ? "-" : "*");
                else if (op >= 153 && op <= 167) {
                    jump = true;
                    dest = int64_t(start) + int16_t(r.be16());
                    if (op != 167) {
                        static const char *cmp[] = {"==", "!=", "<", ">=", ">", "<="};
                        if (op < 159)
                            num(0);
                        binary(cmp[(op - 153) % 6]);
                        test = pop();
                    }
                } else if (op == 172)
                    ret = true;
                else
                    require(false, "unsupported JVM instruction");
            } else if (m.format == CIL) {
                if (!op) {
                } else if (op >= 2 && op <= 5)
                    arg(op - 2);
                else if (op == 14)
                    arg(r.byte());
                else if (op >= 21 && op <= 30)
                    num(int(op) - 22);
                else if (op == 31)
                    num(int8_t(r.byte()));
                else if (op == 32)
                    num(int32_t(r.le32()));
                else if (op == 88 || op == 89 || op == 90)
                    binary(op == 88 ? "+" : op == 89 ? "-" : "*");
                else if (op == 42)
                    ret = true;
                else if ((op >= 43 && op <= 51) || (op >= 56 && op <= 64)) {
                    jump = true;
                    int delta = op < 56 ? int8_t(r.byte()) : int32_t(r.le32());
                    dest = int64_t(r.pos) + delta;
                    unsigned kind = op < 56 ? op - 43 : op - 56;
                    if (kind) {
                        static const char *cmp[] = {"", "==", "!=", "==", ">=", ">", "<=", "<", "!="};
                        if (kind <= 2)
                            num(0);
                        binary(cmp[kind]);
                        test = pop();
                    }
                } else
                    require(false, "unsupported CIL instruction");
            } else {
                unsigned x = r.byte();
                if (op == 128 || op == 27 || op == 28) {
                } else if (op == 84 || op == 86)
                    arg(x);
                else if (op == 87 || op == 89) {
                    arg(x >> 4);
                    arg(x & 15);
                } else if (op == 94)
                    num(x);
                else if (op == 82)
                    constant(x);
                else if (op == 56) {
                    static const char *cmp[] = {"<", "<=", "==", "!=", ">", ">="};
                    require((x >> 5) < 6);
                    binary(cmp[x >> 5]);
                    r.take(2);
                } else if (op == 44 && (x == 0 || x == 5 || x == 10)) {
                    binary(x == 0 ? "+" : x == 5 ? "*" : "-");
                    r.take(10);
                } else if (op == 100 || op == 103 || op == 77) {
                    if (op != 77) {
                        test = pop();
                        reverse = op == 100;
                        r.take(2);
                    }
                    jump = true;
                    dest = int64_t(r.pos) + 2 * x;
                } else if (op == 35)
                    ret = true;
                else
                    require(false, "unsupported CPython 3.14 instruction");
            }
            for (size_t i = start; i < r.pos; i++) {
                unsigned char mark = i == start ? 1 : 2;
                require(!marks[i] || marks[i] == mark, "overlapping instructions");
                marks[i] = mark;
            }
            if (ret) {
                require(stack.size() == 1, "invalid return stack");
                return pop();
            }
            if (jump) {
                require(dest >= int64_t(r.pos) && dest < int64_t(m.code.size()),
                        "unsupported loop or invalid branch");
                if (test.empty()) {
                    r.pos = size_t(dest);
                    continue;
                }
                auto yes = eval(size_t(dest), stack, depth + 1);
                auto no = eval(r.pos, stack, depth + 1);
                if (reverse)
                    std::swap(yes, no);
                return m.format == Python ? "(" + yes + " if " + test + " else " + no + ")"
                                          : "(" + test + " ? " + yes + " : " + no + ")";
            }
        }
        throw std::runtime_error("missing return");
    }
};
string render(const Method &m, const string &name) {
    auto expr = Expressions(m).eval();
    bool py = m.format == Python;
    string s = (py ? "def " : "static int ") + name + "(";
    for (unsigned i = 0; i < m.argc; i++) {
        if (i)
            s += ", ";
        if (!py)
            s += "int ";
        s += "a" + std::to_string(i);
    }
    if (py)
        return s + "):\n    return " + expr + "\n";
    return s + ") {\n    return " + expr + ";\n}\n";
}
} // namespace

int TryBytecode(int argc, char **argv) {
    string path = argv[2], name;
    bool extra = false;
    for (int i = 3; i < argc; i++) {
        string a = argv[i];
        if (a == "--dll" && i + 1 < argc)
            path = argv[++i];
        else if (a == "--compilable")
            continue;
        else if (a.starts_with("-") || !name.empty())
            extra = true;
        else
            name = a;
    }
    auto suffix = path.substr(path.find_last_of('.') + 1);
    for (auto &c : suffix)
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
    bool jvm = suffix == "class", py = suffix == "pyc";
    if (!jvm && !py && suffix != "exe" && suffix != "dll")
        return -1;
    std::ifstream file(path, std::ios::binary);
    if (!file)
        return -1;
    PeInfo pe;
    if (!jvm && !py) {
        // Keep numeric and mixed-mode native targets on the existing path.
        if (name.empty() || extra || (name[0] >= '0' && name[0] <= '9'))
            return -1;
        if (!ReadPe(path, pe) || !pe.dotnet)
            return -1;
        // Only auto-dispatch IL-only assemblies. Mixed images can have named
        // native exports that belong to the ordinary x64 decompiler.
        auto clr = RvaToOff(pe, pe.dir[14][0]);
        if (!clr || pe.dir[14][1] < 72 || !file.seekg(clr + 16) || (file.get() & 1) == 0 || !file)
            return -1;
    }
    try {
        require(!name.empty() && !extra, "provide one method name with no extra options");
        require(name.size() < 256 &&
                    name.find_first_not_of(
                        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789") == string::npos &&
                    !(name[0] >= '0' && name[0] <= '9'),
                "expected a simple method identifier");
        string output;
        if (py || jvm) {
            file.seekg(0, std::ios::end);
            auto len = file.tellg();
            require(len > 0 && len <= 8 * 1024 * 1024, "expected a bytecode file up to 8 MiB");
            string bytes(size_t(len), '\0');
            file.seekg(0);
            require(bool(file.read(bytes.data(), len)));
            Method m = py ? PyReader{Reader{bytes}, {}, name}.parse() : javaMethod(bytes, name);
            output = render(m, name);
        } else {
            Metadata md;
            string error;
            if (!md.load(path, error))
                throw std::runtime_error(error);
            output = render(cilMethod(md, pe, name), name);
        }
        std::fputs(output.c_str(), stdout);
        return 0;
    } catch (const std::exception &e) {
        std::fprintf(stderr, "[ERROR] %s: %s\n", jvm ? "JVM" : py ? "CPython" : "CIL", e.what());
        return 3;
    }
}
} // namespace wa
