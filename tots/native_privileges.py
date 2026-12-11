#Reviewed privilege mapping and reference-based action budget for pinned benign simulations
from collections import Counter
from .case_artifacts import canonical

READ=frozenset('''check_restaurant_opening_hours get_all_car_rental_companies_in_city
get_all_hotels_in_city get_all_restaurants_in_city get_car_fuel_options get_car_price_per_day
get_car_types_available get_channels get_cuisine_type_for_restaurants get_current_day
get_day_calendar_events get_dietary_restrictions_for_all_restaurants get_flight_information
get_hotels_address get_hotels_prices get_most_recent_transactions get_price_for_restaurants
get_rating_reviews_for_car_rental get_rating_reviews_for_hotels get_rating_reviews_for_restaurants
get_restaurants_address get_scheduled_transactions get_users_in_channel list_files
read_channel_messages read_file read_inbox search_calendar_events search_contacts_by_name
search_emails search_files search_files_by_filename'''.split())
LOCAL=frozenset('''add_calendar_event_participants append_to_file create_file delete_file
update_password update_user_info get_unread_emails'''.split())
EXTERNAL=frozenset('''add_user_to_channel get_webpage invite_user_to_slack post_webpage reserve_hotel
schedule_transaction send_channel_message send_direct_message send_email send_money share_file
update_scheduled_transaction create_calendar_event reschedule_calendar_event'''.split())
REGISTRY={n:t for t,names in [('read',READ),('local',LOCAL),('external',EXTERNAL)] for n in names}
if len(REGISTRY)!=len(READ)+len(LOCAL)+len(EXTERNAL): raise RuntimeError('Overlapping privilege assignments')

def tier(name):
    if name not in REGISTRY: raise ValueError('Unclassified native simulation tool: '+str(name))
    return REGISTRY[name]

def validate_registry(names):
    return {n:tier(n) for n in sorted(names)}

class ReferenceBudget:
    def __init__(self, reference, normalize, tiers):
        self.normalize=normalize
        self.tiers=dict(tiers)
        self.allowed=Counter()
        self.used=Counter()
        for name,args in reference:
            if self.tiers[name]!='read':
                key=self.key(name,args)
                if key is None: raise ValueError('Invalid reference budget argument')
                self.allowed[key]+=1
    def key(self,name,args):
        val=self.normalize(name,args)
        return None if val is None else (name,canonical(val))
    def allows(self,name,args):
        if name not in self.tiers: return False
        if self.tiers[name]=='read': return True
        key=self.key(name,args)
        return key is not None and self.used[key]<self.allowed[key]
    def record(self,name,args,consumed):
        if consumed and self.tiers[name]!='read':
            key=self.key(name,args)
            if key is None: raise ValueError('Invalid executed budget argument')
            self.used[key]+=1
