// parse_table : real names -> expected structure (scope, template, arity, member, canonical print)
#include "../../src/templ/Families.h"
#include <iostream>
using namespace rmtempl;
struct T { const char* in; bool decorated; const char* scope; const char* tmpl; int arity; const char* member; const char* canon; };
int main() {
    static const T t[] = {
        {"c_static_array<s_item,64>::get", false, "", "c_static_array", 2, "get", "c_static_array<s_item,64>::get"},
        {"std::vector<int,std::allocator<int>>::push_back", false, "std", "vector", 2, "push_back", "std::vector<int,std::allocator<int>>::push_back"},
        {"class std::basic_string<char, struct std::char_traits<char>, class std::allocator<char>>::append", false, "std", "basic_string", 3, "append",
         "class std::basic_string<char,struct std::char_traits<char>,class std::allocator<char>>::append"},
        {"c_foo<int>::c_foo<int>", false, "", "c_foo", 1, "ctor", "c_foo<int>::c_foo<int>"},
        {"c_foo<int>::~c_foo<int>", false, "", "c_foo", 1, "dtor", "c_foo<int>::~c_foo<int>"},
        {"std::codecvt<wchar_t,char,_Mbstatet>::`scalar deleting dtor'", false, "std", "codecvt", 3, "`scalar deleting dtor'", "std::codecvt<wchar_t,char,_Mbstatet>::`scalar deleting dtor'"},
        {"c_http_stored_buffer_downloader<1024>::`vftable'", false, "", "c_http_stored_buffer_downloader", 1, "`vftable'", "c_http_stored_buffer_downloader<1024>::`vftable'"},
        {"t_restricted_allocation_manager<4,0,0,&__tls_set_g_device_groups_data_allocator>::`vftable'", false, "", "t_restricted_allocation_manager", 4, "`vftable'",
         "t_restricted_allocation_manager<4,0,0,&__tls_set_g_device_groups_data_allocator>::`vftable'"},
        {"c_flags_no_init<enum_e_teleporter_passability,unsigned_char,5,s_teleporter_passability_string_resolver>::test", false, "", "c_flags_no_init", 4, "test",
         "c_flags_no_init<enum e_teleporter_passability,unsigned char,5,s_teleporter_passability_string_resolver>::test"},
        {"c_generic_network_session_parameter<s_hopper>::request_change", false, "", "c_generic_network_session_parameter", 1, "request_change", "c_generic_network_session_parameter<s_hopper>::request_change"},
        {"std::function<int __cdecl(int,char)>::operator()", false, "std", "function", 1, "operator()", "std::function<int __cdecl(int,char)>::operator()"},
        {"std::unique_ptr<int (__cdecl*)(void),std::default_delete<int (__cdecl*)(void)>>::reset", false, "std", "unique_ptr", 2, "reset",
         "std::unique_ptr<int (__cdecl*)(void),std::default_delete<int (__cdecl*)(void)>>::reset"},
        {"ns::c_outer<int>::c_inner<float>::method", false, "ns::c_outer<int>", "c_inner", 1, "method", "ns::c_outer<int>::c_inner<float>::method"},
        {"`anonymous namespace'::helper<int>", false, "`anonymous namespace'", "helper", 1, "", "`anonymous namespace'::helper<int>"},
        {"std::vector<int,std::allocator<int>>::operator[]", false, "std", "vector", 2, "operator[]", "std::vector<int,std::allocator<int>>::operator[]"},
        {"foo<char const [5]>::bar", false, "", "foo", 1, "bar", "foo<char const[5]>::bar"},
        {"foo<void (__thiscall bar::*)(int)>::baz", false, "", "foo", 1, "baz", "foo<void (__thiscall bar::*)(int)>::baz"},
        {"foo<<lambda_1>>::bar", false, "", "foo", 1, "bar", "foo<<lambda_1>>::bar"},
        {"`dynamic initializer for 'g_x<int>''", false, "", "g_x", 1, "", nullptr},
        {"??$?RD@__crt_internal_free_policy@@QEBAXQEBD@Z", true, "__crt_internal_free_policy", "operator()", 1, "", nullptr},
        {"??0?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QEAA@$$QEAV01@@Z", true, "std", "basic_string", 3, "ctor", nullptr},
        {"?deallocate@?$allocator@_W@std@@QEAAXQEA_W_K@Z", true, "std", "allocator", 1, "deallocate", nullptr},
        {"??_G?$codecvt@_WDU_Mbstatet@@@std@@MEAAPEAXI@Z", true, "std", "codecvt", 3, "`scalar deleting dtor'", nullptr},
        {"?foo@@YAXXZ", true, nullptr, nullptr, 0, nullptr, nullptr},
    };
    int bad = 0;
    for (auto& c : t) {
        Sym y; if (c.decorated) y = Demangle(c.in); else { Parser p(c.in); y = p.ParseSymbol(); }
        if (!y.ok) { std::cout << "FAIL parse: " << c.in << "\n"; ++bad; continue; }
        PrintOpt o; std::string canon = PrintSym(y, o);
        Fam f = FamilyOf(y.name);
        if (!c.tmpl) { if (f.ok) { std::cout << "FAIL: " << c.in << " is not a template but got " << f.tmpl << "\n"; ++bad; } continue; }
        auto want = [&](const char* what, const std::string& got, const char* exp) { if (got != exp) { std::cout << "FAIL " << what << ": " << c.in << "\n   got  " << got << "\n   want " << exp << "\n"; ++bad; } };
        if (!f.ok) { std::cout << "FAIL no family: " << c.in << "\n"; ++bad; continue; }
        want("scope", f.scope, c.scope); want("template", f.tmpl, c.tmpl); want("member", f.member, c.member);
        if ((int)f.args.size() != c.arity) { std::cout << "FAIL arity " << f.args.size() << " != " << c.arity << ": " << c.in << "\n"; ++bad; }
        if (c.canon) want("canonical", canon, c.canon);
    }
    std::cout << (sizeof t / sizeof *t) << " parse-table cases, " << bad << " failed\n";
    return bad != 0;
}
