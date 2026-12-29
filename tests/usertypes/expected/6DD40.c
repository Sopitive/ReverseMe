float __fastcall sub_18006DD40(s_map_variant *a1, int32_t *a2, int32_t *a3)
{
  int maximum_budget;

  if ( a2 != 0 )
    *a2 = a1->spent_budget;
  if ( a3 != 0 )
    *a3 = a1->maximum_budget;
  maximum_budget = a1->maximum_budget;
  if ( maximum_budget <= 0 )
    return 0.0;
  return (float)(int)a1->spent_budget / (float)maximum_budget;
}
