char __fastcall sub_18005092C(int a1, int a2)
{
  int v1;

  v1 = tls->players->data[(unsigned __int16)a1].unit_handle;
  if ( v1 == -1 )
    return 0;
  return sub_18048DC50(v1, a2);
}
