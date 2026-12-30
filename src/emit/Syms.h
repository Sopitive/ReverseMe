#pragma once
// Syms.h — VA -> symbol resolver for `emit`: what a pointer value in the image names in the emitted tree.
//
//   Syms s(model);                       // after Model::buildNames / buildData
//   SymRef r = s.resolve(0x180123450);   // r.kind, r.name, r.addend
//   s.asmExpr(r)  -> "sub_180123450", "qword_180AFA010+16", "__imp_CreateFileW"
//   s.cExpr(r)    -> "(_QWORD)&sub_180123450", "(_QWORD)((char *)&qword_180AFA010 + 16)"
//
// Kinds: a function start (Func), a byte inside an emitted function (FuncInterior: the offset is the
// ORIGINAL's, the rebuilt code differs), the start of a data object (Data), inside one (DataInterior),
// an IAT / delay-IAT slot (Import: `__imp_<cname>`), an address in a data section outside every object
// (Anchor: the writer of globals.S defines a local label there), or nothing (Unresolved: `why`).
#include "EmitLayout.h"
#include "PeInfo.h"
#include <map>
#include <string>
#include <vector>

namespace emitall {

struct SymRef {
    enum Kind : uint8_t { Unresolved, Func, FuncInterior, Data, DataInterior, Import, Anchor };
    Kind kind = Unresolved;
    std::string name;         // symbol (Import: `__imp_<cname>`; Anchor: empty)
    int64_t addend = 0;       // bytes past `name`
    uint32_t rva = 0;         // the target
    const char* why = "";     // Unresolved: the reason
};

class Syms {
public:
    explicit Syms(const Model& m) : m_(m), im_(m.im), pe_(m.pe) {
        for (auto& i : pe_.imports) slot_[i.slot] = "__imp_" + ImportCName(i);
        std::vector<std::pair<uint32_t, uint32_t>> v = pe_.linkerOwned;
        std::sort(v.begin(), v.end());
        for (auto& r : v) {   // merged: sorted, disjoint
            if (!owned_.empty() && r.first <= owned_.back().second) owned_.back().second = std::max(owned_.back().second, r.second);
            else owned_.push_back(r);
        }
    }
    const PeInfo& pe() const { return pe_; }
    SymRef resolveRva(uint32_t rva) const {
        SymRef r; r.rva = rva;
        if (!im_ || rva >= im_->sizeOfImage) { r.why = "outside the image"; return r; }
        const dc::Section* s = im_->sectionOf(rva);
        if (!s) { r.why = "headers / unmapped"; return r; }
        if (auto it = slot_.find(rva); it != slot_.end()) { r.kind = SymRef::Import; r.name = it->second; return r; }
        if (s->exec()) {
            auto f = m_.fnName.find(rva);
            if (f != m_.fnName.end()) { r.kind = SymRef::Func; r.name = f->second; return r; }
            // inside a function of the tree: its primary and the offset (the offset is the ORIGINAL's; the rebuilt code differs)
            if (const dc::RuntimeFn* pd = im_->pdataAt(rva)) {
                auto o = m_.fnName.find(pd->root);
                if (o != m_.fnName.end()) { r.kind = SymRef::FuncInterior; r.name = o->second; r.addend = (int64_t)rva - pd->root; return r; }
            }
            r.why = "code address that is no emitted function"; return r;
        }
        auto o = m_.objs.upper_bound(rva);
        if (o != m_.objs.begin()) {
            --o;
            const DataObj& d = o->second;
            if (rva < d.rva + d.size && im_->sectionOf(d.rva) == s) {
                r.kind = rva == d.rva ? SymRef::Data : SymRef::DataInterior; r.name = d.name; r.addend = rva - d.rva; return r;
            }
        }
        r.kind = SymRef::Anchor; return r;
    }
    SymRef resolve(uint64_t va) const {
        if (va < m_.base || va - m_.base >= (im_ ? im_->sizeOfImage : 0)) { SymRef r; r.why = "not an image address"; return r; }
        return resolveRva((uint32_t)(va - m_.base));
    }
    // asm operand; an Anchor needs the caller's label (`anchor`), Unresolved the raw value
    static std::string asmExpr(const SymRef& r, const std::string& anchor = std::string()) {
        std::string n = r.kind == SymRef::Anchor ? anchor : r.name;
        if (r.addend > 0) n += "+" + std::to_string(r.addend);
        else if (r.addend < 0) n += std::to_string(r.addend);
        return n;
    }
    // C constant expression of the pointer's value (an integer of its width: `(_QWORD)&x`)
    static std::string cExpr(const SymRef& r) {
        if (r.kind == SymRef::Unresolved || r.kind == SymRef::Anchor || r.kind == SymRef::Import) return {};
        std::string a = "&" + r.name;
        if (r.addend) a = "(char *)&" + r.name + (r.addend > 0 ? " + " : " - ") + std::to_string(r.addend > 0 ? r.addend : -r.addend);
        return "(_QWORD)(" + a + ")";
    }
    const std::vector<std::pair<uint32_t, uint32_t>>& ownedRanges() const { return owned_; }
    // the name of a slot's import symbol, "" when rva is no IAT slot
    std::string importAt(uint32_t rva) const { auto it = slot_.find(rva); return it == slot_.end() ? std::string() : it->second; }
    // rva lies in a range the linker writes (IAT, import / export tables, debug data)
    bool linkerOwned(uint32_t rva) const {
        auto it = std::upper_bound(owned_.begin(), owned_.end(), std::make_pair(rva, 0xFFFFFFFFu));
        return it != owned_.begin() && rva < (--it)->second;
    }

private:
    const Model& m_;
    const dc::Image* im_ = nullptr;
    const PeInfo& pe_;
    std::map<uint32_t, std::string> slot_;
    std::vector<std::pair<uint32_t, uint32_t>> owned_;
};

} // namespace emitall
