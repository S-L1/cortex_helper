import json
import ssl
import demisto_client.demisto_api
import requests
from bs4 import BeautifulSoup
from demisto_client.demisto_api.rest import ApiException

print('''
########################################################################################################################
                                                                                                           
\tThis script is used to automatically add the IoCs from a specific web source to the related record in the Cortex.                                                                                                                                             
\t(c) 2026 Sandra Liedtke.                                                                                 
                                                                                                          
########################################################################################################################
''')
cont = input("Want to continue (Yes/No)? ")

if cont.upper() in ["Y", "YES"]:

    # get config
    with open('../config/articles_config.json', 'r') as config_file:
        CONFIG = json.load(config_file)

    user_agent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/70.0.3538.102 Safari/537.36'
    headers = {'User-Agent': user_agent}
    # get the source web page
    source_url = str(input("Enter web source URL to get the IoCs from: "))
    try:
        ioc_source = requests.get(source_url, headers=headers)
        parsed_page = BeautifulSoup(ioc_source.content, 'html.parser')
    except Exception as e:
        print("Error while accessing the source. Cancelling execution...")
        print(e)
        exit()

    # empty variables for later
    ioc_list = []
    add_info = ""
    hash_type = ""
    new_iocs = []
    static_info = False
    static_hash_type = False

    # different handling depending on source type
    source_type = str(input("Select the source type to get the IoCs from (1 = raw github with list of values, 2 = HTML table on web page, 3 = text on web page) "))

    if source_type == str(1):
        ioc_list = parsed_page.text.split("\n")
        # prepare IoCs
        add_info = str(input("Text for the 'Additional Information' field in IoC table: "))
        hash_type = str(input("The type of the IoC (MD5, SHA1, SHA256, SHA512, URL, Name, IP): "))

        for source_row in ioc_list:
            new_iocs.append({'additionalinformation': add_info,'hashtype': [hash_type] , 'hashvalue': source_row})

    elif source_type == str(2):
        ioc_section = parsed_page.body.findAll('tbody')
        # collect all tables and print the total number
        print("\nFound the following " + str(len(ioc_section)) + " tables on the web page:")
        for tbl in ioc_section:
            print("\t - " + str(tbl.parent.attrs))

        # get the correct table by the index provided 
        ioc_table_idx = str(input("\nEnter the index of the table to use: "))
        ioc_table = ioc_section[int(ioc_table_idx)]
        hash_value_idx = str(input("Enter the column index of the hash value: "))

        add_info_idx = str(input("Enter the column index of the 'Additional Information' field: "))
        if add_info_idx == "":
            static_info = True
            add_info = str(input("Text for the 'Additional Information' field in IoC table: "))
        
        hash_type_idx = str(input("Enter the column index of the 'Hash Type' field: "))
        if hash_type_idx == "":
            static_hash_type = True
            hash_type = str(input("The type of the IoC (MD5, SHA1, SHA256, SHA512, URL, Name, IP): "))

        ioc_rows = ioc_table.findAll('tr')
        for ioc_row in ioc_rows:
            td = ioc_row.find_all('td')
            if static_info == False:
                add_info = td[int(add_info_idx)].text
            hash_value = td[int(hash_value_idx)].text
            if static_hash_type == False:
                hash_type = td[int(hash_type_idx)].text
            new_iocs.append({'additionalinformation': add_info,'hashtype': [hash_type] , 'hashvalue': hash_value})

    elif source_type == str(3):
            ioc_start = str(input("Enter the text of the first IoC entry used as a starting point: "))
            ioc_end = str(input("Enter the last text of the IoC Section: "))
            ioc_section = ioc_start + str(parsed_page.body.get_text()).split(ioc_start)[1].split(ioc_end)[0] + ioc_end

            hash_type_idx = str(input("Enter the Hash Type: "))
            ioc_rows = str(ioc_section).strip().split("\n")

            for ioc_row in ioc_rows:
                new_iocs.append({'additionalinformation': 'sample','hashtype': [hash_type] , 'hashvalue': ioc_row})

    else:
        # catch wrong user entry
        print("Not a valid selection. Exiting...")
        exit()

    # api instance
    api_instance = demisto_client.configure(base_url=CONFIG['profiling']['CortexXSOARAPIConfig']['host'],
                                            debug=False,
                                            verify_ssl=ssl.CERT_NONE,
                                            api_key=CONFIG['profiling']['CortexXSOARAPIConfig']['api_key'])

    try:
        # get indicator name to be updated
        ind_alias = str(input("Enter the name of the indicator to be updated with the IoCs: "))

        # set filter
        indicator_filter = demisto_client.demisto_api.IndicatorFilter()
        indicator_filter.query = 'aliases:' + ind_alias

        found_indicator = api_instance.indicators_search(indicator_filter=indicator_filter)

        # update the record if it exists exactly once
        if found_indicator.total == 1:
            ioc_object = demisto_client.demisto_api.IocObject(found_indicator.ioc_objects[0])
            # Mapping of existing values without any change
            ioc_object.custom_fields = found_indicator.ioc_objects[0]['CustomFields']
            ioc_object.calculated_time = found_indicator.ioc_objects[0]['calculatedTime']
            ioc_object.first_seen = found_indicator.ioc_objects[0]['firstSeen']
            ioc_object.first_seen_entry_id = found_indicator.ioc_objects[0]['firstSeenEntryID']
            ioc_object.id = found_indicator.ioc_objects[0]['id']
            ioc_object.indicator_type = found_indicator.ioc_objects[0]['indicator_type']
            ioc_object.last_seen = found_indicator.ioc_objects[0]['lastSeen']
            ioc_object.last_seen_entry_id = found_indicator.ioc_objects[0]['lastSeenEntryID']
            ioc_object.modified = found_indicator.ioc_objects[0]['modified']
            ioc_object.sort_values = found_indicator.ioc_objects[0]['sortValues']
            ioc_object.timestamp = found_indicator.ioc_objects[0]['timestamp']
            ioc_object.value = found_indicator.ioc_objects[0]['value']
            ioc_object.version = found_indicator.ioc_objects[0]['version']

            ioc_object.custom_fields['hashes'] = new_iocs
            ioc_object.score = found_indicator.ioc_objects[0]['score']

            # the actual API-Request
            try:
                api_response = api_instance.indicators_edit(ioc_object=ioc_object)
                print("Updated indicator " + found_indicator.ioc_objects[0]['value'])
            except ApiException as e:
                print("Error while writing to Cortex XSOAR. Cancelling execution for indicator "  + found_indicator.ioc_objects[0]['value'])
                print(e)

    except Exception as e:
        print("Error while writing to Cortex XSOAR. Cancelling execution")
        print(e)
