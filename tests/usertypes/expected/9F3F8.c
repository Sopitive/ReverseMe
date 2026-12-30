void *__fastcall sub_18009F3F8(s_memory_region *a1)
{
  char v1;
  int v2;
  void *base_address;

  if ( a1->critical_section == -1 )
  {
    if ( sub_180012CB4(dword_180C1A290[a1->lock_type]) == 0 )
      return 0;
  }
  else
  {
    v1 = 0;
    if ( sub_180012CB4(a1->lock_id) == 0 )
      return 0;
    v2 = 0;
    if ( a1->mutex_count > 0 )
    {
      while ( (char)sub_180012F5C(a1->mutex_id) != 0 )
      {
        ++v2;
        if ( v2 >= a1->mutex_count )
          break;
      }
    }
    if ( v2 != a1->mutex_count )
    {
      while ( v2 > 0 )
      {
        sub_180012E74(a1->mutex_id);
        --v2;
      }
    }
    else
      v1 = 1;
    sub_180012D40(a1->lock_id, 0);
    if ( v1 == 0 )
      return 0;
  }
  base_address = a1->base_address;
  a1->owner_thread_index = tls->thread_index;
  return base_address;
}
